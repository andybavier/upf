# SPDX-License-Identifier: Apache-2.0
# Copyright 2021 Open Networking Foundation

import json
import math
import time

from common import *
from grpc_test import *
from pkt_utils import GTPU_PORT
from trex_stl_lib.api import (
    STLVM,
    STLFlowLatencyStats,
    STLPktBuilder,
    STLStream,
    STLTXCont,
)
from trex_test import TrexTest
from trex_utils import get_flow_stats

from ptf import testutils

# Counts this test's stream only: port totals also count frames the network
# sends the TRex ports, such as a switch's periodic multicast. Latency stats
# tag the payload, which survives the UPF's GTP-U encapsulation; plain flow
# stats tag the IP header, which doesn't.
PG_ID = 0

# Limits on BESS's FlowMeasure statistics, which measure latency inside the UPF.
# Its histograms count in 1 us buckets up to 100 us, and count a slower packet
# in above_range without measuring it, so a percentile can't exceed 100 us. The
# limits are therefore on the share of packets at or above 100 us, the mean,
# and the spread of the per-flow percentiles across flows, all inside that
# range. At this rate each flow gets about 90 packets, too few for its own p99
# to mean much, so the per-flow percentile checked is p90.
#
# Provisional, to be set from testbed measurements: see
# https://github.com/omec-project/upf/issues/1443.
#
# TESTBED EXPERIMENT, not for merging: this version runs on main, to measure
# what FlowMeasure sees on a UPF that degrades (#1392). On main nothing clears
# the table the traffic is counted in, and that is the condition being
# measured, so this test reads without clearing: it reads the table's counts
# before and after its traffic and subtracts. Percentiles can't be subtracted,
# so only the counts, the share of slow packets and the mean are checked.
MODULES = [("preQos", "preQosFlowMeasure"), ("postDlQos", "postDLQosFlowMeasure")]
QUANTILES = [50, 90, 99]
FLOW_QUANTILE_INDEX = 1  # per-flow p90
FLOWS_PERCENTILE = 99  # of the flows' per-flow p90s
MAX_SLOW_SHARE = 0.001  # packets with latency or jitter >= 100 us
MAX_MEAN_LATENCY_US = 50
MAX_FLOWS_P90_LATENCY_US = 50
MAX_FLOWS_P90_JITTER_US = 50


class PerFlowQosMetricsTest(TrexTest, GrpcTest):
    """
    Generates 1 Mpps downlink traffic for 10k dest UE IP addresses. Uses
    BESS-UPF QoS metrics to verify baseline packet loss, latency, and jitter
    results.
    """

    def snapshot(self):
        """
        Read the active table's counts without clearing it, and leave the
        same table active: flip, read the retired table, flip back.
        """
        flag = flip(self)
        try:
            return {
                key: self._readFlowMeasurement(
                    module=module, clear=False, quantiles=QUANTILES, flag=flag
                )
                for key, module in MODULES
            }
        finally:
            flip(self)

    @autocleanup
    def runTest(self):
        n3TEID = 0
        endIP = UE_IP_START + UE_COUNT - 1

        # program UPF for downlink traffic by installing PDRs and FARs
        print("Installing PDRs and FARs...")
        for i in range(UE_COUNT):
            # install N6 DL PDR to match UE dst IP
            pdrDown = self.createPDR(
                srcIface=CORE,
                dstIP=int(UE_IP_START + i),
                srcIfaceMask=0xFF,
                dstIPMask=0xFFFFFFFF,
                precedence=255,
                fseID=n3TEID + i + 1,  # start from 1
                ctrID=0,
                farID=i,
                qerIDList=[N6, 1],
                needDecap=0,
            )
            self.addPDR(pdrDown)

            # install N6 DL FAR for encap
            farDown = self.createFAR(
                farID=i,
                fseID=n3TEID + i + 1,  # start from 1
                applyAction=ACTION_FORWARD,
                dstIntf=DST_ACCESS,
                tunnelType=0x1,
                tunnelIP4Src=int(N3_IP),
                tunnelIP4Dst=int(GNB_IP),
                tunnelTEID=0,
                tunnelPort=GTPU_PORT,
            )
            self.addFAR(farDown)

            # install N6 DL/UL application QER
            qer = self.createQER(
                gate=GATE_UNMETER,
                qerID=N6,
                fseID=n3TEID + i + 1,  # start from 1
                qfi=9,
                ulGbr=0,
                ulMbr=0,
                dlGbr=0,
                dlMbr=0,
                burstDurationMs=10,
            )
            self.addApplicationQER(qer)

        # set up trex to send traffic thru UPF
        print("Setting up TRex client...")
        vm = STLVM()
        vm.var(
            name="dst",
            min_value=str(UE_IP_START),
            max_value=str(endIP),
            size=4,
            op="random",
        )
        vm.write(fv_name="dst", pkt_offset="IP.dst")
        vm.fix_chksum()

        pkt = testutils.simple_udp_packet(
            pktlen=PKT_SIZE,
            eth_dst=UPF_CORE_MAC,
            with_udp_chksum=False,
        )
        stream = STLStream(
            packet=STLPktBuilder(pkt=pkt, vm=vm),
            mode=STLTXCont(pps=RATE),
            flow_stats=STLFlowLatencyStats(pg_id=PG_ID),
        )
        self.trex_client.add_streams(stream, ports=[UPF_CORE_PORT])

        before = self.snapshot()

        print("Running traffic...")
        s_time = time.time()
        self.trex_client.start(ports=[UPF_CORE_PORT], mult="1", duration=DURATION)
        self.trex_client.wait_on_traffic(ports=[UPF_CORE_PORT])
        print(f"Duration was {time.time() - s_time}")

        # The table's counts after the traffic, less those before it. Each
        # snapshot's flip waits for packets still in BESS to drain.
        after = self.snapshot()
        stats = {key: delta(before[key], after[key]) for key, _ in MODULES}

        trex_stats = self.trex_client.get_stats()

        flow_stats = get_flow_stats(PG_ID, trex_stats)
        sent_packets = flow_stats.tx_packets
        recv_packets = flow_stats.rx_packets

        # 0% packet loss
        self.assertEqual(
            sent_packets,
            recv_packets,
            f"Didn't receive all packets; sent {sent_packets}, received {recv_packets}",
        )

        summary = {key: summarize(stats[key]) for key, _ in MODULES}
        print("QOS-METRICS " + json.dumps(summary))

        dl = summary["postDlQos"]
        self.assertGreater(dl["flows"], 0, "BESS returned no downlink QoS stats")

        for hist in ("latency", "jitter"):
            self.assertLessEqual(
                dl[hist]["slow_share"],
                MAX_SLOW_SHARE,
                f"{dl[hist]['slow_packets']} of {dl[hist]['packets']} packets had "
                f"{hist} of 100 us or more",
            )

        self.assertLessEqual(
            dl["latency"]["mean_us"],
            MAX_MEAN_LATENCY_US,
            f"Mean latency was {dl['latency']['mean_us']} us",
        )


def flip(test):
    """Flip the FlowMeasure buffers; return the flag the flip retired."""
    arg = Any()
    arg.Pack(module_msg.FlowMeasureCommandFlipArg())
    response = test.sendModuleCommand(
        bess_msg.CommandRequest(name="preQosFlowMeasure", cmd="flip", arg=arg)
    )
    msg = module_msg.FlowMeasureFlipResponse()
    response.data.Unpack(msg)
    return msg.old_flag


def delta(before, after):
    """
    Per flow, the additive histogram fields of after less those of before.
    A read without statistics returns a dict rather than a list.
    """
    if not isinstance(after, list):
        return []
    previous = {}
    if isinstance(before, list):
        previous = {(f.get("fseid"), f.get("pdr")): f for f in before}

    flows = []
    for f in after:
        b = previous.get((f.get("fseid"), f.get("pdr")), {})
        flow = {}
        for hist in ("latency", "jitter"):
            a, p = f.get(hist, {}), b.get(hist, {})
            flow[hist] = {
                k: str(int(a.get(k, 0)) - int(p.get(k, 0)))
                for k in ("count", "aboveRange", "totalNs")
            }
        flows.append(flow)
    return flows


def percentile(values, p):
    """Nearest-rank percentile of a non-empty list."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def summarize(flows):
    """
    Summarize one FlowMeasure module's per-flow stats, as returned by
    getSessionStats, across all flows. Times are in us.
    """
    if not isinstance(flows, list) or not flows:
        return {"flows": 0}

    summary = {"flows": len(flows)}
    for hist in ("latency", "jitter"):
        h = [f.get(hist, {}) for f in flows]
        packets = sum(int(x.get("count", 0)) for x in h)
        slow = sum(int(x.get("aboveRange", 0)) for x in h)
        total_ns = sum(int(x.get("totalNs", 0)) for x in h)
        flow_quantiles = [
            int(x["percentileValuesNs"][FLOW_QUANTILE_INDEX]) / 1000
            for x in h
            if len(x.get("percentileValuesNs", [])) > FLOW_QUANTILE_INDEX
        ]

        summary[hist] = {
            "packets": packets,
            "slow_packets": slow,
            "slow_share": slow / packets if packets else 0,
            # Counts a packet of 100 us or more as 100 us.
            "mean_us": total_ns / packets / 1000 if packets else 0,
            "flows_p90_us": (
                percentile(flow_quantiles, FLOWS_PERCENTILE) if flow_quantiles else 0
            ),
            "max_flow_p90_us": max(flow_quantiles, default=0),
        }

    return summary

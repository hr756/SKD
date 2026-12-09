README for Garnet3.0
Written By: Tushar Krishna (tushar@ece.gatech.edu)
Last Updated: Sep 9, 2020
-------------------------------------------------------

Garnet Network Parameters and Setup:
- GarnetNetwork.py
    * defaults can be overwritten from command line (see configs/network/Network.py)
- GarnetNetwork.hh/cc
    * sets up the routers and links
    * collects stats


CODE FLOW
- NetworkInterface.cc::wakeup()
    * Every NI connected to one coherence protocol controller on one end, and one router on the other.
    * receives messages from coherence protocol buffer in appropriate vnet and converts them into network packets and sends them into the network.
        * garnet adds the ability to capture a network trace at this point.
    * receives flits from the network, extracts the protocol message and sends it to the coherence protocol buffer in appropriate vnet.
    * manages flow-control (i.e., credits) with its attached router.
    * The consuming flit/credit output link of the NI is put in the global event queue with a timestamp set to next cycle.
      The eventqueue calls the wakeup function in the consumer.

- NetworkLink.cc::wakeup()
    * receives flits from NI/router and sends it to NI/router after m_latency cycles delay
        * Default latency value for every link can be set from command line (see configs/network/Network.py)
        * Per link latency can be overwritten in the topology file
    * The consumer of the link (NI/router) is put in the global event queue with a timestamp set after m_latency cycles.
      The eventqueue calls the wakeup function in the consumer.

- Router.cc::wakeup()
    * Loop through all InputUnits and call their wakeup()
    * Loop through all OutputUnits and call their wakeup()
    * Call SwitchAllocator's wakeup()
    * Call CrossbarSwitch's wakeup()
    * The router's wakeup function is called whenever any of its modules (InputUnit, OutputUnit, SwitchAllocator, CrossbarSwitch) have
      a ready flit/credit to act upon this cycle.

- InputUnit.cc::wakeup()
    * Read input flit from upstream router if it is ready for this cycle
    * For HEAD/HEAD_TAIL flits, perform route computation, and update route in the VC.
    * Buffer the flit for (m_latency - 1) cycles and mark it valid for SwitchAllocation starting that cycle.
        * Default latency for every router can be set from command line (see configs/network/Network.py)
        * Per router latency (i.e., num pipeline stages) can be set in the topology file

- OutputUnit.cc::wakeup()
    * Read input credit from downstream router if it is ready for this cycle
    * Increment the credit in the appropriate output VC state.
    * Mark output VC as free if the credit carries is_free_signal as true

- SwitchAllocator.cc::wakeup()
    * Note: SwitchAllocator performs VC arbitration and selection within it.
    * SA-I (or SA-i): Loop through all input VCs at every input port, and select one in a round robin manner.
        * For HEAD/HEAD_TAIL flits only select an input VC whose output port has at least one free output VC.
        * For BODY/TAIL flits, only select an input VC that has credits in its output VC.
    * Place a request for the output port from this VC.
    * SA-II (or SA-o): Loop through all output ports, and select one input VC (that placed a request during SA-I) as the winner for this output port in a round robin manner.
        * For HEAD/HEAD_TAIL flits, perform outvc allocation (i.e., select a free VC from the output port).
        * For BODY/TAIL flits, decrement a credit in the output vc.
    * Read the flit out from the input VC, and send it to the CrossbarSwitch
    * Send a increment_credit signal to the upstream router for this input VC.
        * for HEAD_TAIL/TAIL flits, mark is_free_signal as true in the credit.
        * The input unit sends the credit out on the credit link to the upstream router.
    * Reschedule the Router to wakeup next cycle for any flits ready for SA next cycle.

- CrossbarSwitch.cc::wakeup()
    * Loop through all input ports, and send the winning flit out of its output port onto the output link.
    * The consuming flit output link of the router is put in the global event queue with a timestamp set to next cycle.
      The eventqueue calls the wakeup function in the consumer.


If a clock domain crossing(CDC) or Serializer-Deserializer unit is
instantiated, then the Network Brisge takes over the flit in HeteroGarnet.
- NetworkBridge::wakeup()
    * Check if SerDes is enabled and do appropriate calculations for
    serializing or deserializing the flits
    * Check if CDC is enabled and schedule all the flits according
    to the consumers clock domain.


Periodic secure-link experiment
-------------------------------
Build gem5 with the Garnet_standalone protocol, then run, for example:

build/NULL/gem5.opt configs/example/garnet_synth_traffic.py \
    --network=garnet --topology=Mesh_XY --routing-algorithm=1 \
    --num-cpus=16 --num-dirs=16 --mesh-rows=4 \
    --secure-link-experiment --sys-clock=200MHz --ruby-clock=200MHz \
    --injectionrate=0.2 --sim-cycles=10000

Use the path of your Garnet_standalone binary if different. This example
uses a 4x4 mesh; adjust the node count and mesh rows for your experiment.
The synthetic script defaults to 200 MHz and 0.2 packets/cycle/node.
Background traffic uses the usual single-path routing on vnets 0-2 and
never triggers MKDP in this experiment. Shares use vnet 3 and compete for
physical network resources with background traffic.

One global attempt occurs at cycles 100, 200, ... strictly before the
simulation limit. Each attempt uniformly selects two distinct L1 nodes.
Two shares use the existing MKDP path algorithm (mcmf by default). Share
injection cannot begin before attempt cycle + 7, modeling share generation
and path selection together. After the final share arrives, a one-cycle
reconstruction event completes the link. At 200 MHz, one cycle is 5 ns.
Reported latency includes preparation, queueing, transport of all shares,
reconstruction, and a one-flit default-path ACK back to the source.
Completion is recorded when the source receives that ACK.
This models timing and share transport, not cryptographic computation.

A completed node pair can be selected again and starts a fresh exchange.
Selecting a pair still in flight counts as BUSY and does not disturb it.
Fewer than two distinct encodable paths counts as NO_TWO_PATHS, rather
than silently treating a single-path exchange as a two-path success.
The experiment requires equal CPU/directory counts, Mesh_XY with XY
routing, identical system/Ruby clocks, and no extra path-delay ticks.

Each completed exchange prints a separate SECURE_LINK line with src, dst,
start_cycle, end_cycle, and latency_cycles. BUSY and NO_TWO_PATHS attempts
print their status separately. The following network statistics are
independent of ordinary packet latency (system.ruby.network.*):

    secure_link_attempts        All periodic attempts
    secure_link_busy            Attempts skipped for an in-flight pair
    secure_link_failed          Attempts without two encodable paths
    secure_links_completed      Exchanges with ACK received by the source
    secure_link_pending         Exchanges unfinished at simulation end
    secure_link_latency_cycles  Sum of completed exchange latencies
    secure_link_avg_cycles      Mean completed exchange latency

Unfinished exchanges are excluded from the latency mean. If no exchange
completes, the mean is undefined. The simulation limit is measured in
system clock cycles, not gem5 ticks.


Method 2: default-path handshake
-------------------------------
Add --secure-link-method=2 to the secure-link experiment command above.
Method 1 remains the default. Both modes retain the 200 MHz clock and 0.2
background injection defaults and make one global attempt every 100 cycles.
Method 2 supports the normal table routing (--routing-algorithm=0) or XY
routing (--routing-algorithm=1); its packets follow exactly the configured
routing algorithm, without selecting MKDP paths or relaying through NIs.

At each attempt, an independent exchange ID and send timer are created.
After exactly 305 cycles, a single 32-byte packet is created at the source
NI and becomes eligible for injection on vnet 0. Before that point, there
is no packet in an NI queue, protocol buffer, router buffer, or VC. Once
eligible, ordinary injection backpressure and network arbitration apply.
With the default 16-byte links, this packet consists of two flits.

On receiving its tail, the destination NI consumes the packet, returns
its VC credit normally, and starts a 305-cycle processing timer. The
packet is not placed in a protocol receive buffer or retained during
this timer. After processing, it sends a one-flit default-path ACK to the
source. Completion is recorded on ACK arrival. The measured latency is:

    305 + data injection/transport + 305 + ACK injection/transport

Thus the fixed processing contribution is 610 cycles (3.050 us at
200 MHz). Ordinary network queues and credits still model transmission;
only the two processing delays are outside the network buffers.

Every periodic method-2 attempt starts an independent exchange, even if
that node pair already has an exchange in progress. Each completion
prints SECURE_LINK_METHOD2 with id, src, dst, start_cycle, end_cycle, and
latency_cycles. Dedicated system.ruby.network statistics are:

    method2_link_attempts        All method-2 attempts
    method2_links_completed      Exchanges with the ACK received by the source
    method2_link_pending         Exchanges unfinished at simulation end
    method2_link_latency_cycles  Sum of completed exchange latencies
    method2_link_avg_cycles      Mean completed exchange latency

Unfinished exchanges are excluded from the mean. Run substantially more
than 610 cycles (for example --sim-cycles=10000) to observe completions.
Pending send/completion timers do not extend the configured simulation
limit. Method-1 secure_link_* statistics remain separate.


Method 3: cached endpoint keys with neighbor assistance
-------------------------------------------------------
Select --secure-link-experiment --secure-link-method=3. The same 200 MHz
clock, 0.2 background injection rate, and one global random node-pair
attempt per 100 cycles apply. Each overall exchange has an independent
ID. Session keys belong to individual nodes, not node pairs, and are
initially absent. The implementation models key validity and timing,
not cryptographic key generation or a shared pairwise key value.

An overall exchange follows this order:

1. The source checks its cached node session key. If absent, it performs
   neighbor-assisted key acquisition as described below.
2. Once the source key is valid, it sends a 32-byte packet to the selected
   destination using ordinary default-path routing on vnet 0.
3. Only after receiving that complete packet does the destination check
   its node session key. If absent, it performs its own neighbor-assisted
   key acquisition. An existing valid destination key is reused.
4. The exchange completes once the peer packet has arrived and both
   endpoint keys are valid in the current global key generation. There is
   no extra ACK for method 3. This is simulator-observed overall completion.

Each node acquires its key from all one-hop topology neighbors and one
uniformly random node at exactly two topology hops (Manhattan distance
in Mesh_XY). The node sends each helper a separate one-flit request. Only
when a helper receives that request does it generate its 32-byte response.
Both directions use ordinary table or XY routing on vnet 0. After the
last complete helper response arrives, the acquiring node processes for
seven cycles, outside network/protocol buffers, then caches a valid key.
If no exactly-two-hop helper exists, affected overall exchanges fail with
NO_TWO_HOP_NODE. Nodes at corners, edges and interiors use their actual
neighbor counts. Concurrent exchanges waiting for the same node share
one in-progress acquisition, then reuse its cached key. A node may assist
another node without first acquiring a key of its own.

At cycles 5000, 10000, ... all node keys expire simultaneously, before
normal network events at that edge. Keys are regenerated on demand;
expiration does not proactively send helper requests from every node.
Any unfinished overall exchange restarts its source-key/peer-packet/
destination-key sequence in the new generation, keeping its original
request timestamp. Old packets can still occupy network resources, but
stale responses, processing timers and peer packets cannot validate keys
or finish exchanges in the new generation. Acquisitions have unique IDs
and peer packets carry generation metadata to enforce this rule.

Each METHOD3_KEY_REQUEST line identifies a node acquisition and its helper
count; METHOD3_KEY_READY records cached key availability. Global expiry
prints METHOD3_KEY_INVALIDATION. Each SECURE_LINK_METHOD3 completion line
records the overall id, src, dst, epoch, start_cycle, end_cycle and
latency_cycles. The overall latency includes all required source and
destination acquisitions, seven-cycle processing per fresh key, peer
packet transport, dispatch, injection backpressure and network queueing.
Cached keys remove the corresponding acquisition cost.

Dedicated system.ruby.network statistics are:

    method3_link_attempts        Overall random node-pair requests
    method3_links_completed      Overall exchanges with both keys valid
    method3_link_failed          Exchanges with no two-hop helper available
    method3_link_pending         Overall exchanges unfinished at run end
    method3_link_latency_cycles  Sum of completed overall exchange latencies
    method3_link_avg_cycles      Mean completed overall exchange latency

The simulation stops at its configured cycle limit without draining
packets or timers. Pending exchanges do not enter the latency mean.
Methods 1 and 2 retain their existing behavior and separate statistics.


Control-packet sizes and completion points
------------------------------------------
Method 1: two 32-byte shares, then one one-flit ACK from receiver to source
following the one-cycle reconstruction. Method 2: one 32-byte data packet,
then one one-flit ACK following the 305-cycle receiver processing.
Both methods finish when the source receives the ACK. These ACKs use
ordinary default-path routing on vnet 0 and are included in link latency.
Method 3: each endpoint missing a valid key sends a one-flit request per
helper and receives one 32-byte response per helper, then processes for
seven cycles. A separate 32-byte source-to-destination packet connects
the two endpoint stages. There is no additional method-3 completion ACK.
All control packets use the output link width as their modeled byte size,
so they are one flit (16 bytes with the default 16-byte link width).
Data packets retain a fixed 32-byte modeled size. Simulation metadata is
not counted as additional wire bytes. In-flight ACKs remain pending if
the simulation ends before their arrival.


Network and algorithm latency decomposition
--------------------------------------------
All three methods report completed-exchange latency as:

    latency_cycles = network_cycles + algorithm_cycles

These are end-to-end elapsed-time components, not sums over individual
packets or helpers. Parallel paths are accounted through their effect
on exchange completion, without double-counting concurrent packets.
Network time includes packet injection, dispatch, backpressure, queueing,
transport and ACK reception where applicable. It is total exchange time
minus time spent waiting for modeled local algorithm processing. This
is broader than Garnet's per-packet network-latency statistic: it also
includes communication scheduling and retries.

Method 1 algorithm time is share/path preparation plus reconstruction
(default 7 + 1 = 8 cycles). Method 2 algorithm time is 305 + 305 = 610
cycles. Their network components include the final one-flit ACK.

Method 3 algorithm time integrates only the seven-cycle key processing
intervals that the exchange actually waits for at its current endpoint
stage. Reusing a valid key costs zero algorithm cycles. Joining another
exchange's acquisition part-way through processing counts only the
remaining processing wait. Waiting for helper packets counts as network
time. Source and destination stages are sequential; destination processing
that finishes while the peer packet is still in flight is not charged
to that exchange. At a global invalidation, any partial processing wait
already incurred is retained, and subsequent retry processing is added.
Thus method 3 is not assigned a fixed seven or fourteen cycles per link.

Every completed SECURE_LINK / SECURE_LINK_METHOD2 / SECURE_LINK_METHOD3
line includes network_cycles and algorithm_cycles alongside latency_cycles.
The stats.txt network namespace (system.ruby.network) contains:

    secure_link_avg_network_cycles       Method 1 mean network time
    secure_link_avg_algorithm_cycles     Method 1 mean algorithm time
    method2_link_avg_network_cycles      Method 2 mean network time
    method2_link_avg_algorithm_cycles    Method 2 mean algorithm time
    method3_link_avg_network_cycles      Method 3 mean network time
    method3_link_avg_algorithm_cycles    Method 3 mean algorithm time

Corresponding *_network_cycles and *_algorithm_cycles statistics without
"avg_" are sums over completed exchanges. Both components use the same
completed-exchange denominator as the existing *_avg_cycles total. Failed
and pending exchanges are excluded from all three means. If none complete,
means are undefined. At 200 MHz, multiply cycles by 5 to obtain nanoseconds.

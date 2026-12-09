/*
 * Copyright (c) 2020 Advanced Micro Devices, Inc.
 * Copyright (c) 2008 Princeton University
 * Copyright (c) 2016 Georgia Institute of Technology
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met: redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer;
 * redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution;
 * neither the name of the copyright holders nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */


#include "mem/ruby/network/garnet/GarnetNetwork.hh"

#include <algorithm>
#include <cassert>
#include <cstdlib>

#include "base/cast.hh"
#include "base/compiler.hh"
#include "debug/RubyNetwork.hh"
#include "mem/ruby/common/NetDest.hh"
#include "mem/ruby/network/MessageBuffer.hh"
#include "mem/ruby/network/garnet/CommonTypes.hh"
#include "mem/ruby/network/garnet/CreditLink.hh"
#include "mem/ruby/network/garnet/GarnetLink.hh"
#include "mem/ruby/network/garnet/NetworkInterface.hh"
#include "mem/ruby/network/garnet/NetworkLink.hh"
#include "mem/ruby/network/garnet/Router.hh"
#include "mem/ruby/system/RubySystem.hh"

namespace gem5
{

namespace ruby
{

namespace garnet
{

/*
 * GarnetNetwork sets up the routers and links and collects stats.
 * Default parameters (GarnetNetwork.py) can be overwritten from command line
 * (see configs/network/Network.py)
 */

GarnetNetwork::GarnetNetwork(const Params &p)
    : Network(p)
{
    fatal_if(p.secure_link_method < 1 || p.secure_link_method > 3,
             "Secure-link method must be 1, 2 or 3");
    m_num_rows = p.num_rows;
    m_ni_flit_size = p.ni_flit_size;
    m_max_vcs_per_vnet = 0;
    m_buffers_per_data_vc = p.buffers_per_data_vc;
    m_buffers_per_ctrl_vc = p.buffers_per_ctrl_vc;
    m_routing_algorithm = p.routing_algorithm;
    m_next_packet_id = 0;

    m_enable_fault_model = p.enable_fault_model;
    if (m_enable_fault_model)
        fault_model = p.fault_model;

    m_mkd_hidden_threat_routers.insert(
        p.mkdp_hidden_threat_routers.begin(),
        p.mkdp_hidden_threat_routers.end());
    m_mkd_known_threat_routers.insert(
        p.mkdp_known_threat_routers.begin(),
        p.mkdp_known_threat_routers.end());
    for (const auto router_id : m_mkd_hidden_threat_routers) {
        fatal_if(m_mkd_known_threat_routers.count(router_id),
                 "Router %u has conflicting MKDP threat identities",
                 router_id);
    }

    m_vnet_type.resize(m_virtual_networks);

    for (int i = 0 ; i < m_virtual_networks ; i++) {
        if (m_vnet_type_names[i] == "response")
            m_vnet_type[i] = DATA_VNET_; // carries data (and ctrl) packets
        else
            m_vnet_type[i] = CTRL_VNET_; // carries only ctrl packets
    }

    // record the routers
    for (std::vector<BasicRouter*>::const_iterator i =  p.routers.begin();
         i != p.routers.end(); ++i) {
        Router* router = safe_cast<Router*>(*i);
        m_routers.push_back(router);

        // initialize the router's network pointers
        router->init_net_ptr(this);
    }
    for (const auto router_id : m_mkd_hidden_threat_routers) {
        fatal_if(router_id >= m_routers.size(),
                 "Hidden-threat router %u is out of range", router_id);
    }
    for (const auto router_id : m_mkd_known_threat_routers) {
        fatal_if(router_id >= m_routers.size(),
                 "Known-threat router %u is out of range", router_id);
    }

    // record the network interfaces
    for (std::vector<ClockedObject*>::const_iterator i = p.netifs.begin();
         i != p.netifs.end(); ++i) {
        NetworkInterface *ni = safe_cast<NetworkInterface *>(*i);
        m_nis.push_back(ni);
        ni->init_net_ptr(this);
    }

    m_mkd_requests.resize(m_nis.size());
    if (p.secure_link_method == 3 && p.mkdp_explicit_only) {
        auto *refresh = new EventFunctionWrapper(
            [this] { invalidateMethod3Keys(); },
            name() + ".method3_expire", true, Event::Default_Pri - 2);
        schedule(*refresh, clockEdge(Cycles(5000)));
    }

    // Print Garnet version
    inform("Garnet version %s\n", garnetVersion);
}

void
GarnetNetwork::init()
{
    Network::init();

    for (int i=0; i < m_nodes; i++) {
        m_nis[i]->addNode(m_toNetQueues[i], m_fromNetQueues[i]);
    }

    // The topology pointer should have already been initialized in the
    // parent network constructor
    assert(m_topology_ptr != NULL);
    m_topology_ptr->createLinks(this);

    // Initialize topology specific parameters
    if (getNumRows() > 0) {
        // Only for Mesh topology
        // m_num_rows and m_num_cols are only used for
        // implementing XY or custom routing in RoutingUnit.cc
        m_num_rows = getNumRows();
        m_num_cols = m_routers.size() / m_num_rows;
        assert(m_num_rows * m_num_cols == m_routers.size());
    } else {
        m_num_rows = -1;
        m_num_cols = -1;
    }

    // FaultModel: declare each router to the fault model
    if (isFaultModelEnabled()) {
        for (std::vector<Router*>::const_iterator i= m_routers.begin();
             i != m_routers.end(); ++i) {
            Router* router = safe_cast<Router*>(*i);
            [[maybe_unused]] int router_id =
                fault_model->declare_router(router->get_num_inports(),
                                            router->get_num_outports(),
                                            router->get_vc_per_vnet(),
                                            getBuffersPerDataVC(),
                                            getBuffersPerCtrlVC());
            assert(router_id == router->get_id());
            router->printAggregateFaultProbability(std::cout);
            router->printFaultVector(std::cout);
        }
    }
}

/*
 * This function creates a link from the Network Interface (NI)
 * into the Network.
 * It creates a Network Link from the NI to a Router and a Credit Link from
 * the Router to the NI
*/

void
GarnetNetwork::makeExtInLink(NodeID global_src, SwitchID dest, BasicLink* link,
                             std::vector<NetDest>& routing_table_entry)
{
    NodeID local_src = getLocalNodeID(global_src);
    assert(local_src < m_nodes);

    GarnetExtLink* garnet_link = safe_cast<GarnetExtLink*>(link);

    // GarnetExtLink is bi-directional
    NetworkLink* net_link = garnet_link->m_network_links[LinkDirection_In];
    net_link->setType(EXT_IN_);
    CreditLink* credit_link = garnet_link->m_credit_links[LinkDirection_In];

    m_networklinks.push_back(net_link);
    m_creditlinks.push_back(credit_link);

    PortDirection dst_inport_dirn = "Local";

    m_max_vcs_per_vnet = std::max(m_max_vcs_per_vnet,
                             m_routers[dest]->get_vc_per_vnet());

    /*
     * We check if a bridge was enabled at any end of the link.
     * The bridge is enabled if either of clock domain
     * crossing (CDC) or Serializer-Deserializer(SerDes) unit is
     * enabled for the link at each end. The bridge encapsulates
     * the functionality for both CDC and SerDes and is a Consumer
     * object similiar to a NetworkLink.
     *
     * If a bridge was enabled we connect the NI and Routers to
     * bridge before connecting the link. Example, if an external
     * bridge is enabled, we would connect:
     * NI--->NetworkBridge--->GarnetExtLink---->Router
     */
    if (garnet_link->extBridgeEn) {
        DPRINTF(RubyNetwork, "Enable external bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->extNetBridge[LinkDirection_In];
        m_nis[local_src]->
        addOutPort(n_bridge,
                   garnet_link->extCredBridge[LinkDirection_In],
                   dest, m_routers[dest]->get_vc_per_vnet());
        m_networkbridges.push_back(n_bridge);
    } else {
        m_nis[local_src]->addOutPort(net_link, credit_link, dest,
            m_routers[dest]->get_vc_per_vnet());
    }

    if (garnet_link->intBridgeEn) {
        DPRINTF(RubyNetwork, "Enable internal bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->intNetBridge[LinkDirection_In];
        m_routers[dest]->
            addInPort(dst_inport_dirn,
                      n_bridge,
                      garnet_link->intCredBridge[LinkDirection_In]);
        m_networkbridges.push_back(n_bridge);
    } else {
        m_routers[dest]->addInPort(dst_inport_dirn, net_link, credit_link);
    }

}

/*
 * This function creates a link from the Network to a NI.
 * It creates a Network Link from a Router to the NI and
 * a Credit Link from NI to the Router
*/

void
GarnetNetwork::makeExtOutLink(SwitchID src, NodeID global_dest,
                              BasicLink* link,
                              std::vector<NetDest>& routing_table_entry)
{
    NodeID local_dest = getLocalNodeID(global_dest);
    assert(local_dest < m_nodes);
    assert(src < m_routers.size());
    assert(m_routers[src] != NULL);

    GarnetExtLink* garnet_link = safe_cast<GarnetExtLink*>(link);

    // GarnetExtLink is bi-directional
    NetworkLink* net_link = garnet_link->m_network_links[LinkDirection_Out];
    net_link->setType(EXT_OUT_);
    CreditLink* credit_link = garnet_link->m_credit_links[LinkDirection_Out];

    m_networklinks.push_back(net_link);
    m_creditlinks.push_back(credit_link);

    PortDirection src_outport_dirn = "Local";

    m_max_vcs_per_vnet = std::max(m_max_vcs_per_vnet,
                             m_routers[src]->get_vc_per_vnet());

    /*
     * We check if a bridge was enabled at any end of the link.
     * The bridge is enabled if either of clock domain
     * crossing (CDC) or Serializer-Deserializer(SerDes) unit is
     * enabled for the link at each end. The bridge encapsulates
     * the functionality for both CDC and SerDes and is a Consumer
     * object similiar to a NetworkLink.
     *
     * If a bridge was enabled we connect the NI and Routers to
     * bridge before connecting the link. Example, if an external
     * bridge is enabled, we would connect:
     * NI<---NetworkBridge<---GarnetExtLink<----Router
     */
    if (garnet_link->extBridgeEn) {
        DPRINTF(RubyNetwork, "Enable external bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->extNetBridge[LinkDirection_Out];
        m_nis[local_dest]->
            addInPort(n_bridge, garnet_link->extCredBridge[LinkDirection_Out]);
        m_networkbridges.push_back(n_bridge);
    } else {
        m_nis[local_dest]->addInPort(net_link, credit_link);
    }

    if (garnet_link->intBridgeEn) {
        DPRINTF(RubyNetwork, "Enable internal bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->intNetBridge[LinkDirection_Out];
        m_routers[src]->
            addOutPort(src_outport_dirn,
                       n_bridge,
                       routing_table_entry, link->m_weight,
                       garnet_link->intCredBridge[LinkDirection_Out],
                       m_routers[src]->get_vc_per_vnet());
        m_networkbridges.push_back(n_bridge);
    } else {
        m_routers[src]->
            addOutPort(src_outport_dirn, net_link,
                       routing_table_entry,
                       link->m_weight, credit_link,
                       m_routers[src]->get_vc_per_vnet());
    }
}

/*
 * This function creates an internal network link between two routers.
 * It adds both the network link and an opposite credit link.
*/

void
GarnetNetwork::makeInternalLink(SwitchID src, SwitchID dest, BasicLink* link,
                                std::vector<NetDest>& routing_table_entry,
                                PortDirection src_outport_dirn,
                                PortDirection dst_inport_dirn)
{
    GarnetIntLink* garnet_link = safe_cast<GarnetIntLink*>(link);

    // GarnetIntLink is unidirectional
    NetworkLink* net_link = garnet_link->m_network_link;
    net_link->setType(INT_);
    CreditLink* credit_link = garnet_link->m_credit_link;

    m_networklinks.push_back(net_link);
    m_creditlinks.push_back(credit_link);

    m_max_vcs_per_vnet = std::max(m_max_vcs_per_vnet,
                             std::max(m_routers[dest]->get_vc_per_vnet(),
                             m_routers[src]->get_vc_per_vnet()));

    /*
     * We check if a bridge was enabled at any end of the link.
     * The bridge is enabled if either of clock domain
     * crossing (CDC) or Serializer-Deserializer(SerDes) unit is
     * enabled for the link at each end. The bridge encapsulates
     * the functionality for both CDC and SerDes and is a Consumer
     * object similiar to a NetworkLink.
     *
     * If a bridge was enabled we connect the NI and Routers to
     * bridge before connecting the link. Example, if a source
     * bridge is enabled, we would connect:
     * Router--->NetworkBridge--->GarnetIntLink---->Router
     */
    if (garnet_link->dstBridgeEn) {
        DPRINTF(RubyNetwork, "Enable destination bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->dstNetBridge;
        m_routers[dest]->addInPort(dst_inport_dirn, n_bridge,
                                   garnet_link->dstCredBridge);
        m_networkbridges.push_back(n_bridge);
    } else {
        m_routers[dest]->addInPort(dst_inport_dirn, net_link, credit_link);
    }

    if (garnet_link->srcBridgeEn) {
        DPRINTF(RubyNetwork, "Enable source bridge for %s\n",
            garnet_link->name());
        NetworkBridge *n_bridge = garnet_link->srcNetBridge;
        m_routers[src]->
            addOutPort(src_outport_dirn, n_bridge,
                       routing_table_entry,
                       link->m_weight, garnet_link->srcCredBridge,
                       m_routers[dest]->get_vc_per_vnet());
        m_networkbridges.push_back(n_bridge);
    } else {
        m_routers[src]->addOutPort(src_outport_dirn, net_link,
                        routing_table_entry,
                        link->m_weight, credit_link,
                        m_routers[dest]->get_vc_per_vnet());
    }
}

// Total routers in the network
int
GarnetNetwork::getNumRouters()
{
    return m_routers.size();
}

// Get ID of router connected to a NI.
int
GarnetNetwork::get_router_id(int global_ni, int vnet)
{
    NodeID local_ni = getLocalNodeID(global_ni);

    return m_nis[local_ni]->get_router_id(vnet);
}

const char *
GarnetNetwork::mkdpThreatIdentity(SwitchID router_id) const
{
    if (m_mkd_hidden_threat_routers.count(router_id))
        return "HIDDEN_THREAT";
    if (m_mkd_known_threat_routers.count(router_id))
        return "KNOWN_THREAT";
    return nullptr;
}

bool
GarnetNetwork::isMkdKnownThreat(SwitchID router_id) const
{
    return m_mkd_known_threat_routers.count(router_id) != 0;
}

void
GarnetNetwork::attemptSecureConnection(NodeID source, NodeID destination)
{
    if (params().secure_link_method == 1) {
        attemptMkdConnection(source, destination);
        return;
    }
    if (params().secure_link_method == 3) {
        attemptMethod3Connection(source, destination);
        return;
    }
    // Pending computation is represented only by an event and metadata.
    // No packet, NI queue entry, or network VC exists during these cycles.
    const uint64_t session_id = m_method2_next_id++;
    ++m_method2_attempts;
    m_method2_sessions.emplace(session_id,
        Method2Session{source, destination, curTick()});
    auto *send = new EventFunctionWrapper(
        [this, session_id, source, destination] {
            m_nis[getLocalNodeID(source)]->sendDefaultSecurePacket(
                destination, session_id);
        }, name() + ".method2_send", true, Event::Default_Pri - 1);
    // Make the packet ready before the NI's normal wakeup at this edge,
    // avoiding a second NI wakeup at the same tick.
    schedule(*send, clockEdge(Cycles(305)));
}

void
GarnetNetwork::attemptMethod3Connection(NodeID source, NodeID destination)
{
    ++m_method3_attempts;
    const uint64_t session_id = m_method3_next_id++;
    m_method3_sessions.emplace(session_id,
        Method3Session{source, destination, curTick(), 0, 0, curTick()});
    advanceMethod3Connections();
}

void
GarnetNetwork::invalidateMethod3Keys()
{
    accountMethod3AlgorithmTime();
    ++m_method3_epoch;
    m_method3_valid_keys.clear();
    m_method3_node_acquisition.clear();
    m_method3_acquisitions.clear();
    // Old packets may still consume bandwidth, but their IDs/epoch cannot
    // install a new key or finish an exchange in the new generation.
    for (auto &[id, session] : m_method3_sessions)
        session.stage = 0;
    std::cout << "METHOD3_KEY_INVALIDATION cycle=" << curCycle()
              << " epoch=" << m_method3_epoch << std::endl;
    advanceMethod3Connections();
    auto *refresh = new EventFunctionWrapper(
        [this] { invalidateMethod3Keys(); },
        name() + ".method3_expire", true, Event::Default_Pri - 2);
    schedule(*refresh, clockEdge(Cycles(5000)));
}

void
GarnetNetwork::accountMethod3AlgorithmTime()
{
    // Integrate only the processing intervals on this exchange's current
    // critical path, including partial waits on shared acquisitions.
    for (auto &[id, session] : m_method3_sessions) {
        if (session.stage != 1) {
            const NodeID node = session.stage == 0 ?
                session.source : session.destination;
            const auto active = m_method3_node_acquisition.find(node);
            if (active != m_method3_node_acquisition.end()) {
                const auto &acquisition =
                    m_method3_acquisitions.at(active->second);
                if (acquisition.processing)
                    session.algorithmTicks += curTick() - session.accountedAt;
            }
        }
        session.accountedAt = curTick();
    }
}

void
GarnetNetwork::advanceMethod3Connections()
{
    accountMethod3AlgorithmTime();
    std::set<NodeID> needed;
    std::vector<uint64_t> completed;
    for (auto &[id, session] : m_method3_sessions) {
        if (session.stage == 0) {
            if (!m_method3_valid_keys.count(session.source)) {
                needed.insert(session.source);
                continue;
            }
            // Source key is ready: send the actual 32-byte peer packet.
            session.stage = 1;
            m_nis[getLocalNodeID(session.source)]->sendDefaultSecurePacket(
                session.destination, id, true, 4, m_method3_epoch);
        } else if (session.stage == 2) {
            if (m_method3_valid_keys.count(session.source) &&
                m_method3_valid_keys.count(session.destination)) {
                completed.push_back(id);
            } else {
                if (!m_method3_valid_keys.count(session.source))
                    needed.insert(session.source);
                if (!m_method3_valid_keys.count(session.destination))
                    needed.insert(session.destination);
            }
        }
    }
    for (const uint64_t id : completed)
        completeMethod3Connection(id);
    for (const NodeID node : needed)
        ensureMethod3Key(node);
}

void
GarnetNetwork::ensureMethod3Key(NodeID node)
{
    if (m_method3_valid_keys.count(node) ||
        m_method3_node_acquisition.count(node))
        return;
    const int router = get_router_id(node, 0);
    const int cols = getNumCols();
    fatal_if(cols <= 0, "Method 3 requires a Mesh_XY topology");
    std::set<NodeID> helpers;
    std::vector<NodeID> two_hop;
    for (int candidate = 0; candidate < getNumRouters(); ++candidate) {
        const int distance = std::abs(candidate % cols - router % cols) +
            std::abs(candidate / cols - router / cols);
        if (distance == 1)
            helpers.insert(candidate);
        else if (distance == 2)
            two_hop.push_back(candidate);
    }
    if (two_hop.empty()) {
        // Fail affected overall exchanges; no partial helper set is valid.
        for (auto it = m_method3_sessions.begin();
             it != m_method3_sessions.end();) {
            const auto &session = it->second;
            if (session.source == node || session.destination == node) {
                ++m_method3_failed;
                std::cout << "SECURE_LINK_METHOD3 id=" << it->first
                          << " status=NO_TWO_HOP_NODE node=" << node
                          << std::endl;
                it = m_method3_sessions.erase(it);
            } else {
                ++it;
            }
        }
        return;
    }
    const NodeID extra = two_hop[m_method3_rng->random<unsigned>(
        0, two_hop.size() - 1)];
    helpers.insert(extra);
    const uint64_t acquisition = m_method3_next_acquisition++;
    m_method3_node_acquisition.emplace(node, acquisition);
    m_method3_acquisitions.emplace(acquisition,
        Method3Acquisition{node, m_method3_epoch, helpers});
    std::cout << "METHOD3_KEY_REQUEST id=" << acquisition
              << " node=" << node << " epoch=" << m_method3_epoch
              << " extra_two_hop=" << extra
              << " helpers=" << helpers.size() << std::endl;
    for (const NodeID helper : helpers) {
        m_nis[getLocalNodeID(node)]->sendDefaultSecurePacket(
            helper, acquisition, true, 3);
    }
}

void
GarnetNetwork::receiveMethod3Packet(uint64_t acquisition_id, NodeID helper,
                                   NodeID receiver)
{
    const auto it = m_method3_acquisitions.find(acquisition_id);
    if (it == m_method3_acquisitions.end())
        return; // Stale data after a global invalidation.
    auto &acquisition = it->second;
    fatal_if(receiver != acquisition.node,
             "Method-3 helper packet arrived at an unexpected receiver");
    if (!acquisition.pendingHelpers.erase(helper) ||
        !acquisition.pendingHelpers.empty())
        return;
    accountMethod3AlgorithmTime();
    acquisition.processing = true;
    auto *complete = new EventFunctionWrapper(
        [this, acquisition_id] { finishMethod3Key(acquisition_id); },
        name() + ".method3_key_ready", true);
    schedule(*complete, clockEdge(Cycles(7)));
}

void
GarnetNetwork::finishMethod3Key(uint64_t acquisition_id)
{
    const auto it = m_method3_acquisitions.find(acquisition_id);
    if (it == m_method3_acquisitions.end())
        return; // The seven-cycle timer crossed an invalidation boundary.
    const auto acquisition = it->second;
    if (acquisition.epoch != m_method3_epoch)
        return;
    accountMethod3AlgorithmTime();
    m_method3_valid_keys.insert(acquisition.node);
    m_method3_node_acquisition.erase(acquisition.node);
    m_method3_acquisitions.erase(it);
    std::cout << "METHOD3_KEY_READY node=" << acquisition.node
              << " epoch=" << m_method3_epoch
              << " cycle=" << curCycle() << std::endl;
    advanceMethod3Connections();
}

void
GarnetNetwork::receiveMethod3Link(uint64_t session_id, uint64_t epoch,
                                 NodeID receiver)
{
    if (epoch != m_method3_epoch)
        return;
    const auto it = m_method3_sessions.find(session_id);
    if (it == m_method3_sessions.end() || it->second.stage != 1)
        return;
    fatal_if(receiver != it->second.destination,
             "Method-3 peer packet arrived at an unexpected receiver");
    accountMethod3AlgorithmTime();
    it->second.stage = 2;
    advanceMethod3Connections();
}

void
GarnetNetwork::completeMethod3Connection(uint64_t session_id)
{
    const auto it = m_method3_sessions.find(session_id);
    assert(it != m_method3_sessions.end());
    const auto &session = it->second;
    assert(session.stage == 2 &&
           m_method3_valid_keys.count(session.source) &&
           m_method3_valid_keys.count(session.destination));
    const double cycles = double(curTick() - session.started) / clockPeriod();
    ++m_method3_completed;
    m_method3_latency_cycles += cycles;
    const double algorithm_cycles =
        double(session.algorithmTicks) / clockPeriod();
    assert(cycles >= algorithm_cycles);
    m_method3_algorithm_cycles += algorithm_cycles;
    m_method3_network_cycles += cycles - algorithm_cycles;
    std::cout << "SECURE_LINK_METHOD3 id=" << session_id
              << " src=" << session.source << " dst=" << session.destination
              << " epoch=" << m_method3_epoch
              << " start_cycle=" << session.started / clockPeriod()
              << " end_cycle=" << curTick() / clockPeriod()
              << " latency_cycles=" << cycles
              << " network_cycles=" << cycles - algorithm_cycles
              << " algorithm_cycles=" << algorithm_cycles << std::endl;
    m_method3_sessions.erase(it);
}

void
GarnetNetwork::receiveMethod2Packet(uint64_t session_id)
{
    fatal_if(!m_method2_sessions.count(session_id),
             "Unknown method-2 session %llu", session_id);
    // The NI releases the tail and its VC immediately. Only this event
    // remains during receiver processing; no receive buffer is retained.
    auto *complete = new EventFunctionWrapper(
        [this, session_id] {
            const auto &session = m_method2_sessions.at(session_id);
            auto *receiver = m_nis[getLocalNodeID(session.destination)];
            receiver->sendDefaultSecurePacket(
                session.source, session_id, false, 2);
        }, name() + ".method2_ack", true);
    schedule(*complete, clockEdge(Cycles(305)));
}

void
GarnetNetwork::completeMethod2Connection(uint64_t session_id)
{
    const auto it = m_method2_sessions.find(session_id);
    assert(it != m_method2_sessions.end());
    const auto &session = it->second;
    const double cycles = double(curTick() - session.started) / clockPeriod();
    ++m_method2_completed;
    m_method2_latency_cycles += cycles;
    const double algorithm_cycles = 305 + 305;
    assert(cycles >= algorithm_cycles);
    m_method2_algorithm_cycles += algorithm_cycles;
    m_method2_network_cycles += cycles - algorithm_cycles;
    std::cout << "SECURE_LINK_METHOD2 id=" << session_id
              << " src=" << session.source << " dst=" << session.destination
              << " start_cycle=" << session.started / clockPeriod()
              << " end_cycle=" << curTick() / clockPeriod()
              << " latency_cycles=" << cycles
              << " network_cycles=" << cycles - algorithm_cycles
              << " algorithm_cycles=" << algorithm_cycles << std::endl;
    m_method2_sessions.erase(it);
}

void
GarnetNetwork::attemptMkdConnection(NodeID source, NodeID destination)
{
    ++m_secure_attempts;
    const auto reverse = std::make_pair(destination, source);
    const auto pair = std::make_pair(source, destination);
    if (m_secure_started.count(pair) || m_secure_started.count(reverse)) {
        ++m_secure_busy;
        std::cout << "SECURE_LINK src=" << source << " dst=" << destination
                  << " status=BUSY" << std::endl;
        return;
    }
    m_secure_started.emplace(pair, curTick());
    m_nis[getLocalNodeID(source)]->resetMkdSession(destination);
    m_nis[getLocalNodeID(destination)]->resetMkdSession(source);
    m_mkd_requested_pairs.erase({std::min(source, destination),
                                std::max(source, destination)});
    requestMkdConnection(source, destination);
}

void
GarnetNetwork::failMkdConnection(NodeID source, NodeID destination)
{
    if (!m_secure_started.erase({source, destination}))
        return;
    ++m_secure_failed;
    std::cout << "SECURE_LINK src=" << source << " dst=" << destination
              << " status=NO_TWO_PATHS" << std::endl;
}

Tick
GarnetNetwork::mkdPreparationReady(NodeID source, NodeID destination) const
{
    const auto it = m_secure_started.find({source, destination});
    return it == m_secure_started.end() ? curTick() :
        it->second + cyclesToTicks(params().mkdp_prepare_cycles);
}

void
GarnetNetwork::completeMkdConnection(NodeID source, NodeID destination)
{
    const auto it = m_secure_started.find({source, destination});
    if (it == m_secure_started.end())
        return;
    const double cycles = double(curTick() - it->second) / clockPeriod();
    ++m_secure_completed;
    m_secure_latency_cycles += cycles;
    const double algorithm_cycles = double(params().mkdp_prepare_cycles) +
        double(params().mkdp_reconstruct_cycles);
    assert(cycles >= algorithm_cycles);
    m_secure_algorithm_cycles += algorithm_cycles;
    m_secure_network_cycles += cycles - algorithm_cycles;
    std::cout << "SECURE_LINK src=" << source << " dst=" << destination
              << " start_cycle=" << it->second / clockPeriod()
              << " end_cycle=" << curTick() / clockPeriod()
              << " latency_cycles=" << cycles
              << " network_cycles=" << cycles - algorithm_cycles
              << " algorithm_cycles=" << algorithm_cycles << std::endl;
    m_secure_started.erase(it);
}

void
GarnetNetwork::requestMkdConnection(NodeID source, NodeID destination)
{
    if (source == destination)
        return;
    const NodeID low = std::min(source, destination);
    const NodeID high = std::max(source, destination);
    if (!m_mkd_requested_pairs.emplace(low, high).second)
        return;

    const NodeID local_source = getLocalNodeID(source);
    fatal_if(local_source >= m_mkd_requests.size(),
             "MKDP source NI %u is out of range", source);
    m_mkd_requests[local_source].push_back(destination);
    m_nis[local_source]->scheduleEvent(Cycles(1));
}

bool
GarnetNetwork::consumeMkdConnection(NodeID source, NodeID &destination)
{
    const NodeID local_source = getLocalNodeID(source);
    fatal_if(local_source >= m_mkd_requests.size(),
             "MKDP source NI %u is out of range", source);
    auto &requests = m_mkd_requests[local_source];
    if (requests.empty())
        return false;
    destination = requests.front();
    requests.pop_front();
    return true;
}

void
GarnetNetwork::regStats()
{
    Network::regStats();

    m_method3_attempts.name(name() + ".method3_link_attempts");
    m_method3_completed.name(name() + ".method3_links_completed");
    m_method3_failed.name(name() + ".method3_link_failed");
    m_method3_pending.name(name() + ".method3_link_pending");
    m_method3_pending = m_method3_attempts - m_method3_completed -
        m_method3_failed;
    m_method3_latency_cycles.name(name() + ".method3_link_latency_cycles");
    m_method3_avg_cycles.name(name() + ".method3_link_avg_cycles");
    m_method3_avg_cycles = m_method3_latency_cycles / m_method3_completed;
    m_method3_algorithm_cycles.name(name() + ".method3_link_algorithm_cycles");
    m_method3_network_cycles.name(name() + ".method3_link_network_cycles");
    m_method3_avg_algorithm_cycles.name(
        name() + ".method3_link_avg_algorithm_cycles");
    m_method3_avg_network_cycles.name(
        name() + ".method3_link_avg_network_cycles");
    m_method3_avg_algorithm_cycles =
        m_method3_algorithm_cycles / m_method3_completed;
    m_method3_avg_network_cycles =
        m_method3_network_cycles / m_method3_completed;

    m_method2_attempts.name(name() + ".method2_link_attempts");
    m_method2_completed.name(name() + ".method2_links_completed");
    m_method2_pending.name(name() + ".method2_link_pending");
    m_method2_pending = m_method2_attempts - m_method2_completed;
    m_method2_latency_cycles.name(name() + ".method2_link_latency_cycles");
    m_method2_avg_cycles.name(name() + ".method2_link_avg_cycles");
    m_method2_avg_cycles = m_method2_latency_cycles / m_method2_completed;
    m_method2_algorithm_cycles.name(name() + ".method2_link_algorithm_cycles");
    m_method2_network_cycles.name(name() + ".method2_link_network_cycles");
    m_method2_avg_algorithm_cycles.name(
        name() + ".method2_link_avg_algorithm_cycles");
    m_method2_avg_network_cycles.name(
        name() + ".method2_link_avg_network_cycles");
    m_method2_avg_algorithm_cycles =
        m_method2_algorithm_cycles / m_method2_completed;
    m_method2_avg_network_cycles =
        m_method2_network_cycles / m_method2_completed;

    m_secure_attempts.name(name() + ".secure_link_attempts");
    m_secure_busy.name(name() + ".secure_link_busy");
    m_secure_completed.name(name() + ".secure_links_completed");
    m_secure_failed.name(name() + ".secure_link_failed");
    m_secure_pending.name(name() + ".secure_link_pending");
    m_secure_pending = m_secure_attempts - m_secure_busy -
        m_secure_completed - m_secure_failed;
    m_secure_latency_cycles.name(name() + ".secure_link_latency_cycles");
    m_secure_avg_cycles.name(name() + ".secure_link_avg_cycles");
    m_secure_avg_cycles = m_secure_latency_cycles / m_secure_completed;
    m_secure_algorithm_cycles.name(name() + ".secure_link_algorithm_cycles");
    m_secure_network_cycles.name(name() + ".secure_link_network_cycles");
    m_secure_avg_algorithm_cycles.name(
        name() + ".secure_link_avg_algorithm_cycles");
    m_secure_avg_network_cycles.name(
        name() + ".secure_link_avg_network_cycles");
    m_secure_avg_algorithm_cycles =
        m_secure_algorithm_cycles / m_secure_completed;
    m_secure_avg_network_cycles =
        m_secure_network_cycles / m_secure_completed;

    // Packets
    m_packets_received
        .init(m_virtual_networks)
        .name(name() + ".packets_received")
        .flags(statistics::pdf | statistics::total | statistics::nozero |
            statistics::oneline)
        ;

    m_packets_injected
        .init(m_virtual_networks)
        .name(name() + ".packets_injected")
        .flags(statistics::pdf | statistics::total | statistics::nozero |
            statistics::oneline)
        ;

    m_packet_network_latency
        .init(m_virtual_networks)
        .name(name() + ".packet_network_latency")
        .flags(statistics::oneline)
        ;

    m_packet_queueing_latency
        .init(m_virtual_networks)
        .name(name() + ".packet_queueing_latency")
        .flags(statistics::oneline)
        ;

    for (int i = 0; i < m_virtual_networks; i++) {
        m_packets_received.subname(i, csprintf("vnet-%i", i));
        m_packets_injected.subname(i, csprintf("vnet-%i", i));
        m_packet_network_latency.subname(i, csprintf("vnet-%i", i));
        m_packet_queueing_latency.subname(i, csprintf("vnet-%i", i));
    }

    m_avg_packet_vnet_latency
        .name(name() + ".average_packet_vnet_latency")
        .flags(statistics::oneline);
    m_avg_packet_vnet_latency =
        m_packet_network_latency / m_packets_received;

    m_avg_packet_vqueue_latency
        .name(name() + ".average_packet_vqueue_latency")
        .flags(statistics::oneline);
    m_avg_packet_vqueue_latency =
        m_packet_queueing_latency / m_packets_received;

    m_avg_packet_network_latency
        .name(name() + ".average_packet_network_latency");
    m_avg_packet_network_latency =
        sum(m_packet_network_latency) / sum(m_packets_received);

    m_avg_packet_queueing_latency
        .name(name() + ".average_packet_queueing_latency");
    m_avg_packet_queueing_latency
        = sum(m_packet_queueing_latency) / sum(m_packets_received);

    m_avg_packet_latency
        .name(name() + ".average_packet_latency");
    m_avg_packet_latency
        = m_avg_packet_network_latency + m_avg_packet_queueing_latency;

    // Flits
    m_flits_received
        .init(m_virtual_networks)
        .name(name() + ".flits_received")
        .flags(statistics::pdf | statistics::total | statistics::nozero |
            statistics::oneline)
        ;

    m_flits_injected
        .init(m_virtual_networks)
        .name(name() + ".flits_injected")
        .flags(statistics::pdf | statistics::total | statistics::nozero |
            statistics::oneline)
        ;

    m_flit_network_latency
        .init(m_virtual_networks)
        .name(name() + ".flit_network_latency")
        .flags(statistics::oneline)
        ;

    m_flit_queueing_latency
        .init(m_virtual_networks)
        .name(name() + ".flit_queueing_latency")
        .flags(statistics::oneline)
        ;

    for (int i = 0; i < m_virtual_networks; i++) {
        m_flits_received.subname(i, csprintf("vnet-%i", i));
        m_flits_injected.subname(i, csprintf("vnet-%i", i));
        m_flit_network_latency.subname(i, csprintf("vnet-%i", i));
        m_flit_queueing_latency.subname(i, csprintf("vnet-%i", i));
    }

    m_avg_flit_vnet_latency
        .name(name() + ".average_flit_vnet_latency")
        .flags(statistics::oneline);
    m_avg_flit_vnet_latency = m_flit_network_latency / m_flits_received;

    m_avg_flit_vqueue_latency
        .name(name() + ".average_flit_vqueue_latency")
        .flags(statistics::oneline);
    m_avg_flit_vqueue_latency =
        m_flit_queueing_latency / m_flits_received;

    m_avg_flit_network_latency
        .name(name() + ".average_flit_network_latency");
    m_avg_flit_network_latency =
        sum(m_flit_network_latency) / sum(m_flits_received);

    m_avg_flit_queueing_latency
        .name(name() + ".average_flit_queueing_latency");
    m_avg_flit_queueing_latency =
        sum(m_flit_queueing_latency) / sum(m_flits_received);

    m_avg_flit_latency
        .name(name() + ".average_flit_latency");
    m_avg_flit_latency =
        m_avg_flit_network_latency + m_avg_flit_queueing_latency;


    // Hops
    m_avg_hops.name(name() + ".average_hops");
    m_avg_hops = m_total_hops / sum(m_flits_received);

    // Links
    m_total_ext_in_link_utilization
        .name(name() + ".ext_in_link_utilization");
    m_total_ext_out_link_utilization
        .name(name() + ".ext_out_link_utilization");
    m_total_int_link_utilization
        .name(name() + ".int_link_utilization");
    m_average_link_utilization
        .name(name() + ".avg_link_utilization");
    m_average_vc_load
        .init(m_virtual_networks * m_max_vcs_per_vnet)
        .name(name() + ".avg_vc_load")
        .flags(statistics::pdf | statistics::total | statistics::nozero |
            statistics::oneline)
        ;

    // Traffic distribution
    for (int source = 0; source < m_routers.size(); ++source) {
        m_data_traffic_distribution.push_back(
            std::vector<statistics::Scalar *>());
        m_ctrl_traffic_distribution.push_back(
            std::vector<statistics::Scalar *>());

        for (int dest = 0; dest < m_routers.size(); ++dest) {
            statistics::Scalar *data_packets = new statistics::Scalar();
            statistics::Scalar *ctrl_packets = new statistics::Scalar();

            data_packets->name(name() + ".data_traffic_distribution." + "n" +
                    std::to_string(source) + "." + "n" + std::to_string(dest));
            m_data_traffic_distribution[source].push_back(data_packets);

            ctrl_packets->name(name() + ".ctrl_traffic_distribution." + "n" +
                    std::to_string(source) + "." + "n" + std::to_string(dest));
            m_ctrl_traffic_distribution[source].push_back(ctrl_packets);
        }
    }
}

void
GarnetNetwork::collateStats()
{
    RubySystem *rs = params().ruby_system;
    double time_delta = double(curCycle() - rs->getStartCycle());

    for (int i = 0; i < m_networklinks.size(); i++) {
        link_type type = m_networklinks[i]->getType();
        int activity = m_networklinks[i]->getLinkUtilization();

        if (type == EXT_IN_)
            m_total_ext_in_link_utilization += activity;
        else if (type == EXT_OUT_)
            m_total_ext_out_link_utilization += activity;
        else if (type == INT_)
            m_total_int_link_utilization += activity;

        m_average_link_utilization +=
            (double(activity) / time_delta);

        std::vector<unsigned int> vc_load = m_networklinks[i]->getVcLoad();
        for (int j = 0; j < vc_load.size(); j++) {
            m_average_vc_load[j] += ((double)vc_load[j] / time_delta);
        }
    }

    // Ask the routers to collate their statistics
    for (int i = 0; i < m_routers.size(); i++) {
        m_routers[i]->collateStats();
    }
}

void
GarnetNetwork::resetStats()
{
    for (int i = 0; i < m_routers.size(); i++) {
        m_routers[i]->resetStats();
    }
    for (int i = 0; i < m_networklinks.size(); i++) {
        m_networklinks[i]->resetStats();
    }
    for (int i = 0; i < m_creditlinks.size(); i++) {
        m_creditlinks[i]->resetStats();
    }
}

void
GarnetNetwork::print(std::ostream& out) const
{
    out << "[GarnetNetwork]";
}

void
GarnetNetwork::update_traffic_distribution(RouteInfo route)
{
    int src_node = route.src_router;
    int dest_node = route.dest_router;
    int vnet = route.vnet;

    if (m_vnet_type[vnet] == DATA_VNET_)
        (*m_data_traffic_distribution[src_node][dest_node])++;
    else
        (*m_ctrl_traffic_distribution[src_node][dest_node])++;
}

bool
GarnetNetwork::functionalRead(Packet *pkt, WriteMask &mask)
{
    bool read = false;
    for (unsigned int i = 0; i < m_routers.size(); i++) {
        if (m_routers[i]->functionalRead(pkt, mask))
            read = true;
    }

    for (unsigned int i = 0; i < m_nis.size(); ++i) {
        if (m_nis[i]->functionalRead(pkt, mask))
            read = true;
    }

    for (unsigned int i = 0; i < m_networklinks.size(); ++i) {
        if (m_networklinks[i]->functionalRead(pkt, mask))
            read = true;
    }

    for (unsigned int i = 0; i < m_networkbridges.size(); ++i) {
        if (m_networkbridges[i]->functionalRead(pkt, mask))
            read = true;
    }

    return read;
}

uint32_t
GarnetNetwork::functionalWrite(Packet *pkt)
{
    uint32_t num_functional_writes = 0;

    for (unsigned int i = 0; i < m_routers.size(); i++) {
        num_functional_writes += m_routers[i]->functionalWrite(pkt);
    }

    for (unsigned int i = 0; i < m_nis.size(); ++i) {
        num_functional_writes += m_nis[i]->functionalWrite(pkt);
    }

    for (unsigned int i = 0; i < m_networklinks.size(); ++i) {
        num_functional_writes += m_networklinks[i]->functionalWrite(pkt);
    }

    return num_functional_writes;
}

} // namespace garnet
} // namespace ruby
} // namespace gem5

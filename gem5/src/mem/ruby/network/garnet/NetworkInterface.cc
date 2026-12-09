/*
 * Copyright (c) 2020 Advanced Micro Devices, Inc.
 * Copyright (c) 2020 Inria
 * Copyright (c) 2016 Georgia Institute of Technology
 * Copyright (c) 2008 Princeton University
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


#include "mem/ruby/network/garnet/NetworkInterface.hh"

#include <array>
#include <cassert>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <limits>
#include <numeric>
#include <queue>
#include <set>
#include <sstream>
#include <tuple>

#include "base/cast.hh"
#include "base/random.hh"
#include "debug/MKDPTraffic.hh"
#include "debug/RubyNetwork.hh"
#include "mem/ruby/network/MessageBuffer.hh"
#include "mem/ruby/network/garnet/Credit.hh"
#include "mem/ruby/network/garnet/flitBuffer.hh"
#include "mem/ruby/slicc_interface/Message.hh"
#include "mem/ruby/system/RubySystem.hh"
#include "mem/ruby/protocol/Garnet_standalone/RequestMsg.hh"

namespace gem5
{

namespace ruby
{

namespace garnet
{

using Garnet_standalone::RequestMsg;

namespace
{
// MKDP uses only the first 32 bytes of the cache-line DataBlock on the wire.
// With a 16-byte link this reduces each handshake packet to two flits.
constexpr unsigned MkdPayloadSize = 32;
constexpr uint8_t MkdMagic = 0x4d;
constexpr uint8_t MkdVersion = 0x01;
constexpr uint8_t MkdMinPathCount = 2;
constexpr uint8_t MkdMaxPathCount = 6;
constexpr unsigned MkdMaxPathRouters =
    (MkdPayloadSize - 4 - 16) / sizeof(uint16_t);

std::string
describeMkd(const RequestMsg &msg, const char *stage)
{
    const DataBlock &payload = msg.getDataBlk();
    std::ostringstream out;
    out << stage << " src=" << msg.getRequestor().num
        << " dest=" << msg.getDestination()
        << " addr=0x" << std::hex << msg.getaddr() << std::dec
        << " is_mkd=" << msg.getisMkd()
        << " payload_size=" << msg.getMkdPayloadSize()
        << " magic=0x" << std::hex << unsigned(payload.getByte(0))
        << " version=0x" << unsigned(payload.getByte(1))
        << " next_index=" << std::dec << unsigned(payload.getByte(2) & 0x0f)
        << " path_count=" << unsigned(payload.getByte(3))
        << " key=";
    for (unsigned i = 0; i < 16; ++i)
        out << std::hex << std::setw(2) << std::setfill('0')
            << unsigned(payload.getByte(4 + i));
    out << " path_routers=";
    for (unsigned i = 0; i < 22; ++i) {
        const unsigned offset = 20 + i * 2;
        const unsigned router = payload.getByte(offset) |
            (unsigned(payload.getByte(offset + 1)) << 8);
        out << (i ? "," : "") << router;
    }
    out << " bytes=";
    for (unsigned i = 0; i < MkdPayloadSize; ++i)
        out << std::hex << std::setw(2) << std::setfill('0')
            << unsigned(payload.getByte(i));
    return out.str();
}
}

NetworkInterface::NetworkInterface(const Params &p)
  : ClockedObject(p), Consumer(this), m_id(p.id),
    m_virtual_networks(p.virt_nets), m_vc_per_vnet(0),
    m_vc_allocator(m_virtual_networks, 0),
    m_deadlock_threshold(p.garnet_deadlock_threshold),
    vc_busy_counter(m_virtual_networks, 0),
    m_mkd_prepare_cycles(p.mkdp_prepare_cycles),
    m_mkd_reconstruct_cycles(p.mkdp_reconstruct_cycles),
    m_mkd_packets(p.mkdp_packets),
    m_mkd_only(p.mkdp_only),
    m_mkd_degraded(p.mkdp_degraded),
    m_mkd_path_algorithm(p.mkdp_path_algorithm),
    m_mkd_path_delay_ticks(p.mkdp_path_delay_ticks),
    m_mkd_max_relays(p.mkdp_max_relays),
    m_mkd_candidate_paths(p.mkdp_candidate_paths),
    m_mkd_min_overlap(p.mkdp_min_overlap),
    m_mkd_rng(Random::genRandom(Random::globalSeed + p.id))
{
    fatal_if(m_mkd_packets == 0,
             "The number of MKDP packets must be greater than zero");
    m_stall_count.resize(m_virtual_networks);
    niOutVcs.resize(0);
    fatal_if(m_mkd_candidate_paths == 0,
             "The MKDP candidate path count must be greater than zero");
}

bool
NetworkInterface::isDefaultSecureMessage(const MsgPtr &msg) const
{
    const auto *request = dynamic_cast<const RequestMsg *>(msg.get());
    return request && (request->getisMethod2() || request->getisMethod3() ||
                       request->getSecureControl() != 0);
}

void
NetworkInterface::sendDefaultSecurePacket(NodeID destination,
                                          uint64_t session_id, bool method3,
                                          int control, uint64_t epoch)
{
    const int block_size = m_net_ptr->getRubySystem()->getBlockSizeBytes();
    auto msg = std::make_shared<RequestMsg>(clockEdge(), block_size,
                                           m_net_ptr->getRubySystem());
    msg->setaddr(Addr(destination) <<
                 m_net_ptr->getRubySystem()->getBlockSizeBits());
    msg->setType(Garnet_standalone::CoherenceRequestType_MSG);
    msg->setRequestor(MachineID(MachineType_L1Cache, m_id));
    msg->setMessageSize(MessageSizeType_Data);
    msg->setSecureControl(control);
    msg->setSecureEpoch(epoch);
    msg->setisMethod2(!method3 && control == 0);
    msg->setisMethod3(method3);
    msg->setSecureID(session_id);
    NetDest dest(m_net_ptr->getRubySystem());
    dest.add(MachineID(MachineType_L1Cache, destination));
    msg->setDestination(dest);
    // Called when a packet becomes ready. Subsequent waiting represents
    // real injection backpressure, not local cryptographic processing.
    m_secure_ready.push_back(msg);
    // Replies may be created inside wakeup; dispatch on the next edge
    // instead of scheduling a second NI wakeup at the same tick.
    scheduleEvent(Cycles(method3 || control ? 1 : 0));
}

bool
NetworkInterface::isMkdMessage(const MsgPtr &msg) const
{
    auto *mkd = dynamic_cast<RequestMsg *>(msg.get());
    if (!mkd || !mkd->getisMkd() ||
        mkd->getMkdPayloadSize() < MkdPayloadSize)
        return false;
    return mkd->getDataBlk().getByte(0) == MkdMagic &&
           mkd->getDataBlk().getByte(1) == MkdVersion &&
           mkd->getDataBlk().getByte(3) >= MkdMinPathCount &&
           mkd->getDataBlk().getByte(3) <= MkdMaxPathCount;
}

void
NetworkInterface::receiveMkdMessage(const MsgPtr &msg)
{
    auto *mkd = dynamic_cast<RequestMsg *>(msg.get());
    if (!mkd) {
        DPRINTF(MKDPTraffic,
                "NI %u rejected incoming MKDP: message is not RequestMsg\n",
                m_id);
        return;
    }

    const DataBlock &payload = mkd->getDataBlk();
    const uint8_t path_count = payload.getByte(3);
    const uint8_t next_index_byte = payload.getByte(2);
    const uint8_t next_index = next_index_byte & 0x0f;
    const uint8_t expected_packets = next_index_byte >> 4;
    if (path_count < MkdMinPathCount ||
        path_count > MkdMaxPathRouters || next_index >= path_count ||
        expected_packets == 0) {
        DPRINTF(MKDPTraffic,
                "NI %u rejected MKDP route metadata: path_count=%u "
                "next_index=%u expected_packets=%u\n",
                m_id, path_count, next_index, expected_packets);
        return;
    }
    DPRINTF(MKDPTraffic, "NI %u received %s\n", m_id,
            describeMkd(*mkd, "MKDP").c_str());
    auto read_router = [&payload](unsigned index) {
        return NodeID(payload.getByte(20 + index * 2)) |
            (NodeID(payload.getByte(21 + index * 2)) << 8);
    };
    const NodeID current_router = m_net_ptr->get_router_id(m_id, 3);
    const NodeID final_router = read_router(path_count - 1);

    DPRINTF(MKDPTraffic,
            "NI %u MKDP route decision: current_router=%u final_router=%u "
            "next_index=%u path_count=%u result=%s\n",
            m_id, current_router, final_router, next_index, path_count,
            current_router == final_router ? "FINAL" : "FORWARD");

    if (current_router != final_router) {
        if (next_index + 1 >= path_count) {
            DPRINTF(MKDPTraffic,
                    "NI %u dropping MKDP with invalid route state: "
                    "current_router=%u final_router=%u next_index=%u "
                    "path_count=%u\n",
                    m_id, current_router, final_router, next_index,
                    path_count);
            return;
        }

        const NodeID next_router = read_router(next_index + 1);
        if (next_router >= m_net_ptr->getNumRouters() ||
            next_router == current_router) {
            DPRINTF(MKDPTraffic,
                    "NI %u dropping MKDP with invalid next router %u\n",
                    m_id, next_router);
            return;
        }

        MsgPtr forwarded = msg->clone();
        auto *forwarded_mkd = dynamic_cast<RequestMsg *>(forwarded.get());
        if (forwarded_mkd == nullptr) {
            DPRINTF(MKDPTraffic,
                    "NI %u dropped MKDP: clone is not RequestMsg\n", m_id);
            return;
        }
        DataBlock forwarded_payload = forwarded_mkd->getDataBlk();
        forwarded_payload.setByte(2, static_cast<uint8_t>(
            (expected_packets << 4) | (next_index + 1)));
        forwarded_mkd->setDataBlk(forwarded_payload);

        NetDest destination(m_net_ptr->getRubySystem());
        destination.add(MachineID(MachineType_L1Cache, next_router));
        forwarded_mkd->setDestination(destination);
        enqueueMkdPending(m_mkd_forward_pending, forwarded,
                          mkd->getRequestor().num, "forward");

        DPRINTF(MKDPTraffic, "NI %u queued forwarded %s\n", m_id,
                describeMkd(*forwarded_mkd, "MKDP").c_str());
        DPRINTF(MKDPTraffic,
                "NI %u forwarded MKDP: current_router=%u next_router=%u "
                "next_index=%u/%u\n",
                m_id, current_router, next_router, next_index + 1,
                path_count);
        return;
    }

    const MachineID source = mkd->getRequestor();
    const NodeID peer = source.num;
    auto &session = m_mkd_sessions[peer];
    for (unsigned i = 0; i < session.key.size(); ++i)
        session.key[i] ^= mkd->getDataBlk().getByte(4 + i);
    session.packetsReceived++;
    if (session.packetsReceived == expected_packets) {
        // Completion is a real event, so a run ending during reconstruction
        // does not count this link as established.
        auto *complete = new EventFunctionWrapper(
            [this, peer] {
                m_mkd_sessions[peer].established = true;
                if (m_net_ptr->explicitMkdOnly()) {
                    sendDefaultSecurePacket(peer, 0, false, 1);
                }
            }, name() + ".reconstruct", true);
        schedule(*complete, clockEdge(m_mkd_reconstruct_cycles));
    }

    DPRINTF(MKDPTraffic,
            "NI %u accepted final MKDP from NI %u: path_count=%u "
            "next_index=%u packets_received=%u/%u session=%s\n",
            m_id, peer, path_count, next_index, session.packetsReceived,
            expected_packets, session.established ? "ESTABLISHED" : "PENDING");
}

MsgPtr
NetworkInterface::makeMkdMessage(NodeID destination, unsigned packetIndex)
{
    const int blockSize = m_net_ptr->getRubySystem()->getBlockSizeBytes();
    auto msg = std::make_shared<RequestMsg>(clockEdge(), blockSize,
                                            m_net_ptr->getRubySystem());
    msg->setaddr(Addr(destination) << m_net_ptr->getRubySystem()->
                 getBlockSizeBits());
    msg->setType(Garnet_standalone::CoherenceRequestType_MSG);
    msg->setRequestor(MachineID(MachineType_L1Cache, m_id));
    msg->setMessageSize(MessageSizeType_Data);
    msg->setisMkd(true);
    msg->setMkdPayloadSize(MkdPayloadSize);

    DataBlock payload(blockSize);
    payload.clear();
    payload.setByte(0, MkdMagic);
    payload.setByte(1, MkdVersion);
    payload.setByte(2, 0);

    const NodeID source_router = m_net_ptr->get_router_id(m_id, 3);
    // In the standalone topology, the peer Router ID is also the peer L1 NI
    // ID used as the MKDP destination.
    const NodeID destination_router = destination;
    auto &paths = m_mkd_paths[destination];
    if (paths.empty())
        paths = selectMkdPaths(source_router, destination_router);
    if (paths.empty()) {
        fatal("NI %u cannot create MKDP for destination %u: no path\n",
              m_id, destination);
    }
    const std::vector<NodeID> &selected = packetIndex < paths.size() ?
        paths[packetIndex] : paths.front();
    // Keep the full path for disjointness decisions, but encode the shortest
    // waypoint sequence whose XY expansion reproduces that path.
    std::vector<NodeID> encoded_path = compressMkdPath(selected);
    DPRINTF(MKDPTraffic,
            "NI %u MKDP full path[%u] for NI %u has %u routers; "
            "encoded waypoint count=%u\n",
            m_id, packetIndex, destination,
            static_cast<unsigned>(selected.size()),
            static_cast<unsigned>(encoded_path.size()));
    if (encoded_path.size() < MkdMinPathCount ||
        encoded_path.size() > MkdMaxPathRouters) {
        // The complete path is valid, but its waypoint representation does
        // not fit in the fixed payload.  Keep the handshake alive by using
        // the legal two-waypoint XY path for this shard.
        DPRINTF(MKDPTraffic,
                "NI %u MKDP path[%u] for NI %u has %u waypoints; "
                "falling back to default XY path\n", m_id, packetIndex,
                destination, static_cast<unsigned>(encoded_path.size()));
        encoded_path = {source_router, destination_router};
    }
    const uint8_t path_count = encoded_path.size();
    fatal_if(paths.size() > 15,
             "NI %u selected too many MKDP paths: %u", m_id,
             static_cast<unsigned>(paths.size()));
    payload.setByte(2, static_cast<uint8_t>((paths.size() << 4) | 1));
    payload.setByte(3, path_count);

    auto write_router = [&payload](unsigned index, NodeID router) {
        payload.setByte(20 + index * 2,
                        static_cast<uint8_t>(router & 0xff));
        payload.setByte(21 + index * 2,
                        static_cast<uint8_t>((router >> 8) & 0xff));
    };
    write_router(0, source_router);
    for (unsigned i = 1; i < encoded_path.size(); ++i)
        write_router(i, encoded_path[i]);

    // The first network destination is the next path node. For the
    // three-node path this is the relay; the relay NI will retarget the
    // message to the final destination before reinjecting it.
    const NodeID first_hop = encoded_path.size() > 1 ? encoded_path[1] :
        destination_router;
    NetDest dest(m_net_ptr->getRubySystem());
    dest.add(MachineID(MachineType_L1Cache, first_hop));
    msg->setDestination(dest);

    auto &session = m_mkd_sessions[destination];
    for (unsigned i = 0; i < session.key.size(); ++i) {
        uint8_t key = m_mkd_rng->random(0, 255);
        if (i == 0)
            key ^= static_cast<uint8_t>(packetIndex);
        payload.setByte(4 + i, key);
        session.key[i] ^= key;
    }
    msg->setDataBlk(payload);
    DPRINTF(MKDPTraffic, "NI %u generated %s\n", m_id,
            describeMkd(*msg, "MKDP").c_str());

    std::ostringstream path;
    path << "[";
    for (unsigned i = 0; i < encoded_path.size(); ++i) {
        if (i)
            path << ",";
        path << encoded_path[i];
    }
    path << "]";
    DPRINTF(MKDPTraffic,
            "NI %u created MKDP[%u] for NI %u: path_count=%u "
            "path=%s key0=%u\n",
            m_id, packetIndex, destination, path_count, path.str().c_str(),
            payload.getByte(4));
    return msg;
}

std::vector<NodeID>
NetworkInterface::compressMkdPath(const std::vector<NodeID> &path) const
{
    if (path.size() <= 2)
        return path;

    const unsigned cols = m_net_ptr->getNumCols();
    auto xy_path = [cols](NodeID source, NodeID destination) {
        std::vector<NodeID> result{source};
        NodeID current = source;
        while (current % cols != destination % cols) {
            current += current % cols < destination % cols ? 1 : -1;
            result.push_back(current);
        }
        while (current / cols != destination / cols) {
            current += current / cols < destination / cols ? cols : -cols;
            result.push_back(current);
        }
        return result;
    };

    std::vector<NodeID> compressed{path.front()};
    size_t anchor = 0;
    while (anchor + 1 < path.size()) {
        size_t best = anchor + 1;
        for (size_t candidate = anchor + 1;
             candidate < path.size(); ++candidate) {
            const auto segment = xy_path(path[anchor], path[candidate]);
            if (segment.size() != candidate - anchor + 1)
                continue;
            bool matches = true;
            for (size_t i = 0; i < segment.size(); ++i) {
                if (segment[i] != path[anchor + i]) {
                    matches = false;
                    break;
                }
            }
            if (matches)
                best = candidate;
        }
        if (best == anchor + 1 && path[best] != path.back()) {
            // The candidate path is not exactly representable by XY
            // waypoints. Preserve progress and let the caller validate it.
            compressed.push_back(path[best]);
        } else {
            compressed.push_back(path[best]);
        }
        anchor = best;
    }
    return compressed;
}

std::vector<std::vector<NodeID>>
NetworkInterface::selectMkdPaths(NodeID source, NodeID destination)
{
    const unsigned routers = m_net_ptr->getNumRouters();
    const unsigned cols = m_net_ptr->getNumCols();
    std::vector<std::vector<NodeID>> result;
    fatal_if(routers == 0 || cols == 0 || source >= routers ||
             destination >= routers,
             "Invalid MKDP path endpoints src=%u dst=%u routers=%u cols=%u",
             source, destination, routers, cols);
    if (m_mkd_path_algorithm == "baseline") {
        DPRINTF(MKDPTraffic,
                "NI %u MKDP path mode=BASELINE src=%u dst=%u\n",
                m_id, source, destination);
        return {{source, destination}};
    }
    const auto endpoints_default = [&]() {
        const int sx = source % cols, sy = source / cols;
        const int dx = destination % cols, dy = destination / cols;
        const bool adjacent = std::abs(sx - dx) + std::abs(sy - dy) == 1;
        return source == destination || adjacent ||
            m_net_ptr->isMkdKnownThreat(source) ||
            m_net_ptr->isMkdKnownThreat(destination);
    };
    if (m_mkd_path_algorithm == "random" ||
        m_mkd_path_algorithm == "rule") {
        if (endpoints_default()) {
            DPRINTF(MKDPTraffic,
                    "NI %u MKDP path mode=DEFAULT algorithm=%s "
                    "src=%u dst=%u (adjacent or known threat endpoint)\n",
                    m_id, m_mkd_path_algorithm.c_str(), source, destination);
            return {{source, destination}};
        }
        auto xy_segment = [cols](NodeID from, NodeID to) {
            std::vector<NodeID> segment{from};
            NodeID current = from;
            while (current % cols != to % cols) {
                current += current % cols < to % cols ? 1 : -1;
                segment.push_back(current);
            }
            while (current / cols != to / cols) {
                current += current / cols < to / cols ? cols : -cols;
                segment.push_back(current);
            }
            return segment;
        };
        auto expand = [&](const std::vector<NodeID> &waypoints) {
            std::vector<NodeID> path{waypoints.front()};
            for (size_t i = 1; i < waypoints.size(); ++i) {
                auto segment = xy_segment(waypoints[i - 1], waypoints[i]);
                path.insert(path.end(), segment.begin() + 1, segment.end());
            }
            return path;
        };
        auto valid = [&](const std::vector<NodeID> &path) {
            std::set<NodeID> seen;
            for (NodeID router : path) {
                if (m_net_ptr->isMkdKnownThreat(router) ||
                    !seen.insert(router).second)
                    return false;
            }
            return path.front() == source && path.back() == destination;
        };
        auto default_length = [&]() {
            return std::abs(int(source % cols) - int(destination % cols)) +
                std::abs(int(source / cols) - int(destination / cols));
        };
        std::vector<std::vector<NodeID>> candidates;
        const unsigned candidate_limit = std::max(1u, m_mkd_candidate_paths);
        auto add_candidate = [&](const std::vector<NodeID> &waypoints) {
            auto path = expand(waypoints);
            if (valid(path) && compressMkdPath(path).size() <=
                    MkdMaxPathRouters &&
                std::find(candidates.begin(), candidates.end(),
                                          path) == candidates.end()) {
                candidates.push_back(std::move(path));
                return true;
            }
            return false;
        };
        const unsigned max_relays = std::min<unsigned>(
            m_mkd_max_relays, routers > 2 ? routers - 2 : 0);
        if (m_mkd_path_algorithm == "random") {
            for (unsigned relay_count = 1;
                 relay_count <= max_relays &&
                 candidates.size() < candidate_limit;
                 ++relay_count) {
                const size_t stage_begin = candidates.size();
                const unsigned remaining_stages = max_relays - relay_count + 1;
                const unsigned remaining_candidates = candidate_limit -
                    static_cast<unsigned>(candidates.size());
                const unsigned stage_limit = std::max(1u,
                    remaining_candidates / remaining_stages);
                const size_t stage_end = candidates.size() + stage_limit;
                std::vector<NodeID> relay_pool;
                relay_pool.reserve(routers - 2);
                for (NodeID router = 0; router < routers; ++router) {
                    if (router != source && router != destination)
                        relay_pool.push_back(router);
                }

                uint64_t selection_space = 1;
                for (unsigned depth = 0; depth < relay_count; ++depth) {
                    const uint64_t choices = relay_pool.size() - depth;
                    if (selection_space >
                        std::numeric_limits<uint64_t>::max() / choices) {
                        selection_space =
                            std::numeric_limits<uint64_t>::max();
                        break;
                    }
                    selection_space *= choices;
                }

                uint64_t combinations_checked = 0;
                std::vector<NodeID> relays;
                std::vector<bool> relay_used(routers, false);
                auto rotate = [&](std::vector<NodeID> &choices) {
                    if (choices.size() <= 1)
                        return;
                    const unsigned shift = m_mkd_rng->random<unsigned>(0, 63);
                    const size_t offset = shift % choices.size();
                    std::rotate(choices.begin(), choices.begin() + offset,
                                choices.end());
                };
                std::function<void(unsigned)> enumerate =
                    [&](unsigned depth) {
                    if (candidates.size() >= stage_end)
                        return;
                    if (depth == relay_count) {
                        ++combinations_checked;
                        std::vector<NodeID> waypoints{source};
                        waypoints.insert(waypoints.end(), relays.begin(),
                                         relays.end());
                        waypoints.push_back(destination);
                        add_candidate(waypoints);
                        return;
                    }

                    std::vector<NodeID> choices;
                    choices.reserve(relay_pool.size() - depth);
                    for (NodeID relay : relay_pool) {
                        if (!relay_used[relay])
                            choices.push_back(relay);
                    }
                    rotate(choices);
                    for (NodeID relay : choices) {
                        if (candidates.size() >= stage_end)
                            break;
                        relay_used[relay] = true;
                        relays.push_back(relay);
                        enumerate(depth + 1);
                        relays.pop_back();
                        relay_used[relay] = false;
                    }
                };
                enumerate(0);
                DPRINTF(MKDPTraffic,
                        "NI %u random relay-layer=%u checked=%llu "
                        "selection-space=%llu accepted=%u layer-limit=%u\n",
                        m_id, relay_count,
                        static_cast<unsigned long long>(combinations_checked),
                        static_cast<unsigned long long>(selection_space),
                        static_cast<unsigned>(candidates.size() - stage_begin),
                        stage_limit);
            }
        } else {
            // The initial anchor is the XY-coordinate intersection formed by
            // the destination column and the source row.
            const NodeID initial_anchor = destination % cols +
                (source / cols) * cols;
            DPRINTF(MKDPTraffic,
                    "NI %u rule initial anchor=%u for src=%u dst=%u "
                    "(x=%u,y=%u)\n",
                    m_id, initial_anchor, source, destination,
                    destination % cols, source / cols);
            auto rule_allowed = [&](NodeID segment_source, NodeID anchor,
                                    NodeID relay) {
                if (relay == source ||
                    relay == destination ||
                    m_net_ptr->isMkdKnownThreat(relay))
                    return false;
                // The anchor of every relay layer may itself be selected as
                // that layer's relay.  The used-router set still prevents a
                // duplicate anchor from being selected in a later layer.
                if (relay == anchor)
                    return true;
                const int rx = int(relay % cols), ry = int(relay / cols);
                const int source_x = int(segment_source % cols);
                const int source_y = int(segment_source / cols);
                const int destination_x = int(destination % cols);
                const int destination_y = int(destination / cols);
                const int dx = destination_x - source_x;
                const int dy = destination_y - source_y;
                const int sx = (dx > 0) - (dx < 0);
                const int sy = (dy > 0) - (dy < 0);
                // For non-collinear communication, exclude exactly the
                // candidates whose XY detour still completely contains the
                // default X-first path:
                //   x_r == x_d, or y_r == y_s, or
                //   sigma_x(x_r-x_d) > 0 and
                //   sigma_y(y_r-y_s) < 0.
                // The current layer's anchor is explicitly allowed above.
                if (sx != 0 && sy != 0) {
                    const int delta_x = sx * (rx - destination_x);
                    const int delta_y = sy * (ry - source_y);
                    if (rx == destination_x || ry == source_y ||
                        (delta_x > 0 && delta_y < 0))
                        return false;
                } else {
                    // Explore both sides of the communication line rather
                    // than excluding the half-plane behind the destination.
                    // Relays on the line add no spatial diversity.
                    if (sx != 0 && ry == source_y)
                        return false;
                    if (sx == 0 && rx == source_x)
                        return false;
                }
                return true;
            };
            auto rule_region = [&](NodeID anchor, NodeID relay) {
                const int ax = anchor % cols, ay = anchor / cols;
                const int rx = relay % cols, ry = relay / cols;
                return ((rx > ax) ? 1 : (rx < ax) ? -1 : 0) * 3 +
                    ((ry > ay) ? 1 : (ry < ay) ? -1 : 0);
            };
            for (unsigned relay_count = 1;
                 relay_count <= max_relays &&
                 candidates.size() < candidate_limit;
                 ++relay_count) {
                const unsigned remaining_stages = max_relays - relay_count + 1;
                const unsigned remaining_candidates = candidate_limit -
                    static_cast<unsigned>(candidates.size());
                unsigned stage_limit = std::max(1u,
                    remaining_candidates / remaining_stages);
                const size_t stage_end = candidates.size() + stage_limit;
                std::vector<NodeID> relays;
                std::set<NodeID> used{source, destination};
                std::function<void(size_t)> enumerate = [&](size_t budget) {
                    const size_t branch_end = std::min(
                        stage_end, candidates.size() + budget);
                    if (candidates.size() >= branch_end)
                        return;
                    if (relays.size() == relay_count) {
                        std::vector<NodeID> waypoints{source};
                        waypoints.insert(waypoints.end(), relays.begin(),
                                         relays.end());
                        waypoints.push_back(destination);
                        add_candidate(waypoints);
                        return;
                    }
                    // Each relay layer starts a new XY segment.  Treat the
                    // previously selected relay as the segment source and
                    // recompute the corresponding X-first turn point.
                    const NodeID segment_source = relays.empty() ?
                        source : relays.back();
                    const NodeID anchor = relays.empty() ? initial_anchor :
                        destination % cols +
                        (segment_source / cols) * cols;
                    // Collinear traffic has two regions, split by its row or
                    // column. Non-collinear traffic uses the anchor regions.
                    auto current_region = [&](NodeID relay) {
                        if (segment_source / cols == destination / cols)
                            return relay / cols > segment_source / cols ?
                                1 : -1;
                        if (segment_source % cols == destination % cols)
                            return relay % cols > segment_source % cols ?
                                1 : -1;
                        return rule_region(anchor, relay);
                    };
                    DPRINTF(MKDPTraffic,
                            "NI %u rule relay-layer=%u segment-src=%u "
                            "anchor=%u destination=%u\n",
                            m_id, static_cast<unsigned>(relays.size() + 1),
                            segment_source, anchor, destination);
                    std::array<unsigned, 9> region_quota{};
                    std::array<unsigned, 9> region_counts{};
                    std::array<size_t, 9> region_used{};
                    std::array<uint64_t, 9> region_remainders{};
                    for (NodeID relay = 0; relay < routers; ++relay) {
                        if (rule_allowed(segment_source, anchor, relay) &&
                            !used.count(relay))
                            ++region_counts[current_region(relay) + 4];
                    }
                    const unsigned total_regions = std::accumulate(
                        region_counts.begin(), region_counts.end(), 0u);
                    if (total_regions != 0) {
                        unsigned assigned = 0;
                        for (unsigned i = 0; i < region_counts.size(); ++i) {
                            const uint64_t share = uint64_t(budget) *
                                region_counts[i];
                            region_quota[i] = share / total_regions;
                            region_remainders[i] = share % total_regions;
                            assigned += region_quota[i];
                        }
                        std::array<unsigned, 9> remainder_order{
                            0, 1, 2, 3, 4, 5, 6, 7, 8};
                        std::stable_sort(remainder_order.begin(),
                            remainder_order.end(),
                            [&](unsigned a, unsigned b) {
                                return region_remainders[a] >
                                    region_remainders[b];
                            });
                        for (unsigned i : remainder_order) {
                            if (assigned < budget && region_counts[i] != 0) {
                                ++region_quota[i];
                                ++assigned;
                            }
                        }
                    }
                    for (unsigned i = 0; i < region_counts.size(); ++i) {
                        if (region_counts[i]) {
                            DPRINTF(MKDPTraffic,
                                    "NI %u rule anchor=%u region=%d "
                                    "eligible=%u quota=%u layer=%u\n",
                                    m_id, anchor, int(i) - 4, region_counts[i],
                                    region_quota[i],
                                    static_cast<unsigned>(relays.size() + 1));
                        }
                    }
                    std::vector<NodeID> relays_by_region;
                    std::array<int, 9> regions{-4, -3, -2, -1, 0, 1, 2,
                                               3, 4};
                    std::stable_sort(regions.begin(), regions.end(),
                        [&](int a, int b) {
                            return region_counts[a + 4] >
                                region_counts[b + 4];
                        });
                    for (int region : regions) {
                        for (NodeID relay = 0; relay < routers; ++relay) {
                            if (rule_allowed(segment_source, anchor, relay) &&
                                !used.count(relay) &&
                                current_region(relay) == region)
                                relays_by_region.push_back(relay);
                        }
                    }
                    auto expand_relay = [&](NodeID relay, size_t allowance) {
                        if (!allowance || !used.insert(relay).second)
                            return;
                        const unsigned region = current_region(relay) + 4;
                        const size_t before = candidates.size();
                        relays.push_back(relay);
                        if (relay == anchor) {
                            DPRINTF(MKDPTraffic,
                                    "NI %u rule branch terminated at "
                                    "relay-layer=%u: relay=%u equals "
                                    "anchor; adding shorter candidate\n",
                                    m_id,
                                    static_cast<unsigned>(relays.size()),
                                    relay);
                            std::vector<NodeID> waypoints{source};
                            waypoints.insert(waypoints.end(), relays.begin(),
                                             relays.end());
                            waypoints.push_back(destination);
                            add_candidate(waypoints);
                        } else {
                            enumerate(allowance);
                        }
                        relays.pop_back();
                        region_used[region] += candidates.size() - before;
                        used.erase(relay);
                    };
                    // Only accepted, unique candidates consume the quota.
                    // Counters belong to this recursion frame, so equal
                    // anchors in other frames do not share their budgets.
                    for (NodeID relay : relays_by_region) {
                        if (candidates.size() >= branch_end)
                            break;
                        const unsigned region = current_region(relay) + 4;
                        if (region_used[region] < region_quota[region]) {
                            expand_relay(relay, std::min(
                                branch_end - candidates.size(),
                                size_t(region_quota[region]) -
                                    region_used[region]));
                        }
                    }
                    // If invalid/duplicate paths leave quotas unused, search
                    // all regions (including zero-quota regions) for extras.
                    for (NodeID relay : relays_by_region) {
                        if (candidates.size() >= branch_end)
                            break;
                        expand_relay(relay, branch_end - candidates.size());
                    }
                };
                enumerate(stage_limit);
            }
        }
        if (candidates.empty()) {
            // Search the SNI graph. Each edge is one threat-free XY leg.
            std::vector<NodeID> predecessor(routers, routers);
            std::vector<unsigned> depth(routers, 0);
            std::queue<NodeID> frontier;
            predecessor[source] = source;
            frontier.push(source);
            while (!frontier.empty() && predecessor[destination] == routers) {
                const NodeID current = frontier.front();
                frontier.pop();
                // The packet stores both endpoints and all intermediate SNIs.
                if (depth[current] == MkdMaxPathRouters - 1)
                    continue;
                for (NodeID next = 0; next < routers; ++next) {
                    if (predecessor[next] != routers)
                        continue;
                    const auto segment = xy_segment(current, next);
                    if (std::any_of(segment.begin() + 1, segment.end(),
                            [&](NodeID router) {
                                return m_net_ptr->isMkdKnownThreat(router);
                            }))
                        continue;
                    predecessor[next] = current;
                    depth[next] = depth[current] + 1;
                    frontier.push(next);
                }
            }
            if (predecessor[destination] != routers) {
                std::vector<NodeID> waypoints;
                for (NodeID node = destination; node != source;
                     node = predecessor[node])
                    waypoints.push_back(node);
                waypoints.push_back(source);
                std::reverse(waypoints.begin(), waypoints.end());
                candidates.push_back(expand(waypoints));
                DPRINTF(MKDPTraffic,
                        "NI %u MKDP BFS fallback src=%u dst=%u legs=%u\n",
                        m_id, source, destination, depth[destination]);
            }
        }
        if (!candidates.empty()) {
            const unsigned generated_candidates = candidates.size();
            auto path_to_string = [](const std::vector<NodeID> &path) {
                std::ostringstream result;
                for (size_t i = 0; i < path.size(); ++i) {
                    if (i)
                        result << ",";
                    result << path[i];
                }
                return result.str();
            };
            const unsigned standard_length = default_length() + 1;
            using PathMask = std::vector<uint64_t>;
            const size_t mask_words = (routers + 63) / 64;
            std::vector<PathMask> candidate_masks;
            candidate_masks.reserve(candidates.size());
            for (const auto &path : candidates) {
                PathMask mask(mask_words, 0);
                for (NodeID router : path) {
                    if (router != source && router != destination)
                        mask[router / 64] |= uint64_t(1) << (router % 64);
                }
                candidate_masks.push_back(mask);
            }
            auto overlap = [](const PathMask &lhs, const PathMask &rhs) {
                assert(lhs.size() == rhs.size());
                unsigned common = 0;
                for (size_t i = 0; i < lhs.size(); ++i)
                    common += __builtin_popcountll(lhs[i] & rhs[i]);
                return common;
            };
            auto mask_to_string = [](const PathMask &mask) {
                std::ostringstream result;
                result << std::hex << std::setfill('0');
                for (auto word = mask.rbegin(); word != mask.rend(); ++word)
                    result << std::setw(16) << *word;
                return result.str();
            };

            std::vector<std::vector<NodeID>> selected;
            std::vector<PathMask> selected_masks;
            std::vector<bool> candidate_selected(candidates.size(), false);
            const size_t target_paths = std::min<size_t>(
                m_mkd_packets, candidates.size());
            PathMask used_mask(mask_words, 0);
            PathMask overlap_mask(mask_words, 0);
            auto select_candidate = [&](bool allow_reuse) {
                size_t best = candidates.size();
                std::tuple<unsigned, unsigned, size_t> best_score;
                for (size_t i = 0; i < candidates.size(); ++i) {
                    if (!allow_reuse && candidate_selected[i])
                        continue;
                    const auto &mask = candidate_masks[i];
                    const auto score = std::make_tuple(
                        m_mkd_min_overlap ? overlap(mask, overlap_mask) : 0u,
                        m_mkd_min_overlap ? overlap(mask, used_mask) : 0u,
                        candidates[i].size() - 1);
                    if (best == candidates.size() || score < best_score) {
                        best = i;
                        best_score = score;
                    }
                }
                assert(best != candidates.size());
                const auto &mask = candidate_masks[best];
                for (size_t word = 0; word < mask_words; ++word) {
                    overlap_mask[word] |= used_mask[word] & mask[word];
                    used_mask[word] |= mask[word];
                }
                selected.push_back(candidates[best]);
                selected_masks.push_back(mask);
                candidate_selected[best] = true;
                const auto [r, q, length] = best_score;
                DPRINTF(MKDPTraffic,
                        "NI %u MKDP selecting candidate[%u] order=%u "
                        "score=(R=%u Q=%u L=%u) reused=%s\n",
                        m_id, static_cast<unsigned>(best),
                        static_cast<unsigned>(selected.size() - 1),
                        r, q, static_cast<unsigned>(length),
                        allow_reuse ? "yes" : "no");
            };
            while (selected.size() < target_paths)
                select_candidate(false);

            // Preserve the shard count even if fewer unique safe candidates
            // exist. Reusing a path sacrifices spatial independence, but each
            // packet still receives its own key in makeMkdMessage().
            const bool reused_paths = selected.size() < m_mkd_packets;
            while (selected.size() < m_mkd_packets) {
                select_candidate(true);
            }

            unsigned total_overlap = 0;
            unsigned total_relays = 0;
            double relative_length_sum = 0.0;
            for (const auto &path : selected) {
                const auto encoded = compressMkdPath(path);
                total_relays += std::max(0, int(encoded.size()) - 2);
                relative_length_sum +=
                    double(path.size()) / standard_length;
            }
            for (size_t i = 0; i < selected_masks.size(); ++i) {
                for (size_t j = i + 1; j < selected.size(); ++j) {
                    total_overlap += overlap(selected_masks[i],
                                             selected_masks[j]);
                }
            }
            const bool disjoint = total_overlap == 0;
            const char *mode = selected.empty() ? "DEFAULT" :
                (!reused_paths && disjoint &&
                 selected.size() >= m_mkd_packets ?
                 "DISJOINT" : "DEGRADED");
            DPRINTF(MKDPTraffic,
                    "NI %u MKDP path mode=%s algorithm=%s src=%u dst=%u "
                    "candidates=%u requested=%u selected=%u "
                    "score=(overlap=%u relays=%u relative_length_sum=%f)\n",
                    m_id, mode, m_mkd_path_algorithm.c_str(), source,
                    destination,
                    generated_candidates,
                    m_mkd_packets, static_cast<unsigned>(selected.size()),
                    total_overlap, total_relays, relative_length_sum);
            for (size_t candidate_index = 0;
                 candidate_index < candidates.size(); ++candidate_index) {
                const auto encoded =
                    compressMkdPath(candidates[candidate_index]);
                const bool is_selected = std::find(
                    selected.begin(), selected.end(),
                    candidates[candidate_index]) != selected.end();
                const std::string mask_string =
                    mask_to_string(candidate_masks[candidate_index]);
                DPRINTF(MKDPTraffic,
                        "NI %u MKDP candidate path[%u] selected=%s "
                        "src=%u dst=%u full=[%s] waypoints=[%s] "
                        "hops=%u relays=%u mask=0x%s "
                        "relative_length=%f\n",
                        m_id, static_cast<unsigned>(candidate_index),
                        is_selected ? "yes" : "no", source, destination,
                        path_to_string(candidates[candidate_index]).c_str(),
                        path_to_string(encoded).c_str(),
                        static_cast<unsigned>(
                            candidates[candidate_index].size() - 1),
                        static_cast<unsigned>(
                            encoded.size() > 1 ? encoded.size() - 2 : 0),
                        mask_string.c_str(),
                        double(candidates[candidate_index].size()) /
                            standard_length);
            }
            for (size_t path_index = 0;
                 path_index < selected.size(); ++path_index) {
                const auto encoded = compressMkdPath(selected[path_index]);
                DPRINTF(MKDPTraffic,
                        "NI %u MKDP selected path[%u] src=%u dst=%u "
                        "full=[%s] waypoints=[%s] hops=%u relays=%u\n",
                        m_id, static_cast<unsigned>(path_index), source,
                        destination,
                        path_to_string(selected[path_index]).c_str(),
                        path_to_string(encoded).c_str(),
                        static_cast<unsigned>(
                            selected[path_index].size() - 1),
                        static_cast<unsigned>(
                            encoded.size() > 1 ? encoded.size() - 2 : 0));
            }
            return selected;
        }
        DPRINTF(MKDPTraffic,
                "NI %u MKDP path mode=DEFAULT algorithm=%s src=%u dst=%u "
                "candidates=0 selected=1 reason=no-safe-encodable-route\n",
                m_id, m_mkd_path_algorithm.c_str(), source, destination);
        return {{source, destination}};
    }
    fatal_if(m_mkd_path_algorithm != "mcmf",
             "Unsupported MKDP path algorithm '%s'",
             m_mkd_path_algorithm.c_str());
    auto adjacent = [cols](NodeID a, NodeID b) {
        const int ax = a % cols, ay = a / cols;
        const int bx = b % cols, by = b / cols;
        return std::abs(ax - bx) + std::abs(ay - by) == 1;
    };
    if (source == destination || adjacent(source, destination) ||
        m_net_ptr->isMkdKnownThreat(source) ||
        m_net_ptr->isMkdKnownThreat(destination)) {
        result.push_back({source, destination});
        DPRINTF(MKDPTraffic, "NI %u MKDP path mode=DEFAULT src=%u dst=%u\n",
                m_id, source, destination);
        return result;
    }

    struct Edge { int to; int rev; int cap; int cost; };
    const int split = routers;
    const int nodes = routers * 2;
    std::vector<std::vector<Edge>> graph(nodes);
    auto add_edge = [&graph](int from, int to, int cap, int cost) {
        graph[from].push_back({to, static_cast<int>(graph[to].size()),
                               cap, cost});
        graph[to].push_back({from, static_cast<int>(graph[from].size()) - 1,
                             0, -cost});
    };
    for (NodeID router = 0; router < routers; ++router) {
        const int capacity = router == source || router == destination ?
            m_mkd_packets : 1;
        if (!m_net_ptr->isMkdKnownThreat(router))
            add_edge(router, split + router, capacity, 0);
    }
    for (NodeID router = 0; router < routers; ++router) {
        if (m_net_ptr->isMkdKnownThreat(router))
            continue;
        const int x = router % cols;
        const int y = router / cols;
        const int neighbors[4] = {x > 0 ? int(router - 1) : -1,
            x + 1 < cols ? int(router + 1) : -1,
            y > 0 ? int(router - cols) : -1,
            y + 1 < (int)((routers + cols - 1) / cols) ?
                int(router + cols) : -1};
        for (int next : neighbors) {
            if (next >= 0 && next < (int)routers &&
                !m_net_ptr->isMkdKnownThreat(next))
                add_edge(split + router, next, 1, 1);
        }
    }

    const int source_node = source;
    const int sink_node = split + destination;
    const int inf = std::numeric_limits<int>::max() / 4;
    std::vector<int> potential(nodes, 0);
    bool degraded_mode = false;
    for (unsigned flow = 0; flow < m_mkd_packets; ++flow) {
        std::vector<int> distance(nodes, inf), prev_node(nodes, -1),
            prev_edge(nodes, -1);
        using QueueEntry = std::pair<int, int>;
        std::priority_queue<QueueEntry, std::vector<QueueEntry>,
                            std::greater<QueueEntry>> worklist;
        distance[source_node] = 0;
        worklist.emplace(0, source_node);
        while (!worklist.empty()) {
            const auto [current_distance, node] = worklist.top();
            worklist.pop();
            if (current_distance != distance[node])
                continue;
            for (int edge = 0; edge < graph[node].size(); ++edge) {
                const auto &candidate = graph[node][edge];
                if (candidate.cap <= 0)
                    continue;
                const int reduced_cost = candidate.cost + potential[node] -
                    potential[candidate.to];
                if (reduced_cost < 0) {
                    DPRINTF(MKDPTraffic,
                            "NI %u invalid negative reduced cost in MKDP "
                            "MCMF: %d -> %d cost=%d potential=(%d,%d)\n",
                            m_id, node, candidate.to, candidate.cost,
                            potential[node], potential[candidate.to]);
                    continue;
                }
                const int next_distance = current_distance + reduced_cost;
                if (next_distance >= distance[candidate.to])
                    continue;
                distance[candidate.to] = next_distance;
                prev_node[candidate.to] = node;
                prev_edge[candidate.to] = edge;
                worklist.emplace(next_distance, candidate.to);
            }
        }
        if (prev_node[sink_node] == -1)
            break;

        for (int node = 0; node < nodes; ++node) {
            if (distance[node] < inf)
                potential[node] += distance[node];
        }

        std::vector<bool> path_seen(nodes, false);
        int steps = 0;
        bool valid_path = true;
        for (int node = sink_node; node != source_node;
             node = prev_node[node]) {
            if (node < 0 || node >= nodes || path_seen[node] ||
                prev_node[node] < 0 || ++steps > nodes) {
                DPRINTF(MKDPTraffic,
                        "NI %u invalid MKDP MCMF predecessor chain "
                        "from=%d to=%d node=%d\n", m_id, source_node,
                        sink_node, node);
                valid_path = false;
                break;
            }
            path_seen[node] = true;
            Edge &edge = graph[prev_node[node]][prev_edge[node]];
            edge.cap--;
            graph[node][edge.rev].cap++;
        }
        if (!valid_path)
            break;
    }

    // Extract paths from used router-to-router edges.  The split graph uses
    // router_in -> router_out for node capacity and router_out -> next_in for
    // links, so the latter edges point to the unsplit router index.
    for (unsigned count = 0; count < m_mkd_packets; ++count) {
        std::vector<NodeID> path{source};
        std::vector<bool> path_seen(routers, false);
        NodeID current = source;
        path_seen[current] = true;
        while (current != destination) {
            NodeID next_router = routers;
            for (auto &edge : graph[split + current]) {
                if (edge.to < 0 || edge.to >= split)
                    continue;
                const NodeID candidate = edge.to;
                if (candidate == current || candidate >= routers)
                    continue;
                // A used forward edge has positive capacity on its reverse
                // edge after flow extraction.
                auto &reverse = graph[edge.to][edge.rev];
                if (reverse.cap > 0) {
                    next_router = candidate;
                    reverse.cap = 0;
                    break;
                }
            }
            if (next_router == routers || path_seen[next_router])
                break;
            path.push_back(next_router);
            current = next_router;
            path_seen[current] = true;
        }
        if (path.back() != destination)
            break;
        result.push_back(path);
    }

    // If the disjoint-flow phase could not provide all requested paths,
    // supplement the result with simple paths from the safe topology.  The
    // candidate cost prefers short paths and penalizes overlap with paths
    // already selected for this session.
    if (m_mkd_degraded && !result.empty() &&
        result.size() < m_mkd_packets) {
        constexpr unsigned MaxDegradedSearchNodes = 100000;
        auto is_link = [cols, routers](NodeID from, NodeID to) {
            const int fx = from % cols, fy = from / cols;
            const int tx = to % cols, ty = to / cols;
            return std::abs(fx - tx) + std::abs(fy - ty) == 1 &&
                to < routers;
        };
        while (result.size() < m_mkd_packets) {
            std::vector<NodeID> best_path;
            int best_cost = std::numeric_limits<int>::max();
            unsigned explored = 0;
            bool search_limit_reached = false;
            std::vector<NodeID> candidate{source};
            std::vector<bool> visited(routers, false);
            visited[source] = true;
            std::function<void(NodeID)> search = [&](NodeID current) {
                if (search_limit_reached)
                    return;
                if (++explored > MaxDegradedSearchNodes) {
                    search_limit_reached = true;
                    return;
                }
                if (current == destination) {
                    bool duplicate = false;
                    for (const auto &path : result) {
                        if (path == candidate) {
                            duplicate = true;
                            break;
                        }
                    }
                    if (duplicate)
                        return;
                    int overlap = 0;
                    for (size_t i = 1; i + 1 < candidate.size(); ++i) {
                        for (const auto &path : result) {
                            if (std::find(path.begin() + 1, path.end() - 1,
                                          candidate[i]) != path.end() - 1) {
                                ++overlap;
                                break;
                            }
                        }
                    }
                    const int cost = static_cast<int>(candidate.size()) +
                        2 * overlap;
                    if (cost < best_cost) {
                        best_cost = cost;
                        best_path = candidate;
                    }
                    return;
                }
                const int x = current % cols;
                const int y = current / cols;
                const int neighbors[4] = {
                    x > 0 ? int(current - 1) : -1,
                    x + 1 < cols ? int(current + 1) : -1,
                    y > 0 ? int(current - cols) : -1,
                    y + 1 < int((routers + cols - 1) / cols) ?
                        int(current + cols) : -1};
                for (int next : neighbors) {
                    if (next < 0 || !is_link(current, next) ||
                        visited[next] ||
                        m_net_ptr->isMkdKnownThreat(next))
                        continue;
                    visited[next] = true;
                    candidate.push_back(next);
                    search(next);
                    candidate.pop_back();
                    visited[next] = false;
                }
            };
            if (m_net_ptr->isMkdKnownThreat(source) ||
                m_net_ptr->isMkdKnownThreat(destination))
                break;
            search(source);
            if (best_path.empty())
                break;
            std::ostringstream full_path;
            for (size_t i = 0; i < best_path.size(); ++i) {
                if (i)
                    full_path << ",";
                full_path << best_path[i];
            }
            DPRINTF(MKDPTraffic,
                    "NI %u MKDP degraded candidate src=%u dst=%u "
                    "path=[%s] length=%u cost=%d explored=%u%s\n",
                    m_id, source, destination, full_path.str().c_str(),
                    static_cast<unsigned>(best_path.size()), best_cost,
                    explored, search_limit_reached ? " limit-reached" : "");
            result.push_back(std::move(best_path));
            degraded_mode = true;
        }
    }
    if (result.empty()) {
        result.clear();
        result.push_back({source, destination});
    }
    DPRINTF(MKDPTraffic, "NI %u MKDP path mode=%s src=%u dst=%u paths=%u\n",
            m_id, degraded_mode ? "DEGRADED" :
            result.size() >= m_mkd_packets ? "DISJOINT" :
            result.size() > 1 ? "DEGRADED" : "DEFAULT", source,
            destination, static_cast<unsigned>(result.size()));
    return result;
}

void
NetworkInterface::startMkdSession(NodeID destination, int vnet)
{
    auto &session = m_mkd_sessions[destination];
    if (session.handshakeStarted || session.established) {
        m_mkd_deferred_sessions.erase(destination);
        return;
    }
    session.handshakeStarted = true;
    const NodeID source_router = m_net_ptr->get_router_id(m_id, 3);
    // Reuse the chosen paths when retrying after queue backpressure.
    if (m_mkd_paths.find(destination) == m_mkd_paths.end())
        m_mkd_paths[destination] = selectMkdPaths(source_router, destination);
    const size_t path_count = m_mkd_paths[destination].size();
    if (m_net_ptr->explicitMkdOnly()) {
        const auto &paths = m_mkd_paths[destination];
        bool valid = path_count == m_mkd_packets && path_count >= 2;
        // Candidate-based modes may reuse a safe route for remaining shares,
        // including when BFS finds the only usable route.
        const bool allow_reuse = m_mkd_path_algorithm == "random" ||
            m_mkd_path_algorithm == "rule";
        std::set<std::vector<NodeID>> unique_paths;
        for (const auto &path : paths) {
            const auto encoded = compressMkdPath(path);
            valid = valid && encoded.size() >= MkdMinPathCount &&
                encoded.size() <= MkdMaxPathRouters;
            if (!allow_reuse)
                valid = unique_paths.insert(path).second && valid;
        }
        if (!valid) {
            m_mkd_deferred_sessions.erase(destination);
            m_net_ptr->failMkdConnection(m_id, destination);
            return;
        }
    }
    const size_t pending_total = m_mkd_forward_pending.size() +
        m_mkd_local_pending.size();
    if (pending_total + path_count > MkdPendingLimit) {
        if (m_mkd_deferred_sessions.emplace(destination, vnet).second) {
            DPRINTF(MKDPTraffic,
                    "NI %u deferred MKDP session to NI %u: need=%u "
                    "pending=%u limit=%u\n",
                    m_id, destination, static_cast<unsigned>(path_count),
                    static_cast<unsigned>(pending_total),
                    static_cast<unsigned>(MkdPendingLimit));
        }
        session.handshakeStarted = false;
        scheduleEvent(Cycles(1));
        return;
    }
    Tick prepare_delay = cyclesToTicks(m_mkd_prepare_cycles);
    if (m_net_ptr->explicitMkdOnly()) {
        const Tick ready = m_net_ptr->mkdPreparationReady(m_id, destination);
        prepare_delay = ready > curTick() ? ready - curTick() : 0;
    }
    const size_t local_begin = m_mkd_local_pending.size();
    bool queued_all = true;
    for (unsigned i = 0; i < path_count; ++i) {
        if (!enqueueMkdPending(m_mkd_local_pending,
                               makeMkdMessage(destination, i), destination,
                               "local", m_mkd_path_delay_ticks +
                               prepare_delay)) {
            queued_all = false;
            break;
        }
    }
    if (!queued_all) {
        m_mkd_local_pending.erase(
            m_mkd_local_pending.begin() + local_begin,
            m_mkd_local_pending.end());
        session.key.fill(0);
        session.packetsReceived = 0;
        session.established = false;
        session.handshakeStarted = false;
        m_mkd_deferred_sessions.emplace(destination, vnet);
        DPRINTF(MKDPTraffic,
                "NI %u rolled back MKDP session to NI %u after enqueue failure\n",
                m_id, destination);
        scheduleEvent(Cycles(1));
        return;
    }
    session.established = true;
    if (m_mkd_deferred_sessions.erase(destination)) {
        DPRINTF(MKDPTraffic,
                "NI %u resumed deferred MKDP session to NI %u\n",
                m_id, destination);
    }
    DPRINTF(MKDPTraffic, "NI %u generated %u MKDP packets for NI %u\n",
            m_id, static_cast<unsigned>(m_mkd_paths[destination].size()),
            destination);
}

bool
NetworkInterface::enqueueMkdPending(std::deque<MkdPending> &queue,
                                     MsgPtr msg, NodeID peer,
                                     const char *kind, Tick delay)
{
    const size_t total = m_mkd_forward_pending.size() +
        m_mkd_local_pending.size();
    if (total >= MkdPendingLimit) {
        DPRINTF(MKDPTraffic,
                "NI %u dropped %s MKDP: pending limit=%u\n",
                m_id, kind, static_cast<unsigned>(MkdPendingLimit));
        return false;
    }
    queue.push_back({msg, peer, curTick(), curTick() + delay});
    return true;
}

bool
NetworkInterface::injectOneMkdPending()
{
    std::deque<MkdPending> *queue = nullptr;
    if (!m_mkd_forward_pending.empty()) {
        queue = &m_mkd_forward_pending;
    } else if (!m_mkd_local_pending.empty()) {
        queue = &m_mkd_local_pending;
    }
    if (queue == nullptr)
        return false;

    MkdPending &pending = queue->front();
    if (curTick() < pending.eligibleAt)
        return false;
    if (!flitisizeMessage(pending.msg, 3)) {
        ++m_mkd_vc_failures;
        m_mkd_max_wait = std::max(m_mkd_max_wait,
                                  curTick() - pending.queuedAt);
        DPRINTF(MKDPTraffic,
                "NI %u deferred MKDP peer=%u pending=%u vc_failures=%llu "
                "wait=%llu\n",
                m_id, pending.peer,
                static_cast<unsigned>(m_mkd_forward_pending.size() +
                                      m_mkd_local_pending.size()),
                m_mkd_vc_failures,
                static_cast<unsigned long long>(curTick() -
                                                pending.queuedAt));
        return false;
    }
    queue->pop_front();
    return true;
}

void
NetworkInterface::addInPort(NetworkLink *in_link,
                              CreditLink *credit_link)
{
    InputPort *newInPort = new InputPort(in_link, credit_link);
    inPorts.push_back(newInPort);
    DPRINTF(RubyNetwork, "Adding input port:%s with vnets %s\n",
    in_link->name(), newInPort->printVnets());

    in_link->setLinkConsumer(this);
    credit_link->setSourceQueue(newInPort->outCreditQueue(), this);
    if (m_vc_per_vnet != 0) {
        in_link->setVcsPerVnet(m_vc_per_vnet);
        credit_link->setVcsPerVnet(m_vc_per_vnet);
    }

}

void
NetworkInterface::addOutPort(NetworkLink *out_link,
                             CreditLink *credit_link,
                             SwitchID router_id, uint32_t consumerVcs)
{
    OutputPort *newOutPort = new OutputPort(out_link, credit_link, router_id);
    outPorts.push_back(newOutPort);

    assert(consumerVcs > 0);
    // We are not allowing different physical links to have different vcs
    // If it is required that the Network Interface support different VCs
    // for every physical link connected to it. Then they need to change
    // the logic within outport and inport.
    if (niOutVcs.size() == 0) {
        m_vc_per_vnet = consumerVcs;
        int m_num_vcs = consumerVcs * m_virtual_networks;
        niOutVcs.resize(m_num_vcs);
        outVcState.reserve(m_num_vcs);
        m_ni_out_vcs_enqueue_time.resize(m_num_vcs);
        // instantiating the NI flit buffers
        for (int i = 0; i < m_num_vcs; i++) {
            m_ni_out_vcs_enqueue_time[i] = Tick(INFINITE_);
            outVcState.emplace_back(i, m_net_ptr, consumerVcs);
        }

        // Reset VC Per VNET for input links already instantiated
        for (auto &iPort: inPorts) {
            NetworkLink *inNetLink = iPort->inNetLink();
            inNetLink->setVcsPerVnet(m_vc_per_vnet);
            credit_link->setVcsPerVnet(m_vc_per_vnet);
        }
    } else {
        fatal_if(consumerVcs != m_vc_per_vnet,
        "%s: Connected Physical links have different vc requests: %d and %d\n",
        name(), consumerVcs, m_vc_per_vnet);
    }

    DPRINTF(RubyNetwork, "OutputPort:%s Vnet: %s\n",
    out_link->name(), newOutPort->printVnets());

    out_link->setSourceQueue(newOutPort->outFlitQueue(), this);
    out_link->setVcsPerVnet(m_vc_per_vnet);
    credit_link->setLinkConsumer(this);
    credit_link->setVcsPerVnet(m_vc_per_vnet);
}

void
NetworkInterface::addNode(std::vector<MessageBuffer *>& in,
                          std::vector<MessageBuffer *>& out)
{
    inNode_ptr = in;
    outNode_ptr = out;

    for (auto& it : in) {
        if (it != nullptr) {
            it->setConsumer(this);
        }
    }
}

void
NetworkInterface::dequeueCallback()
{
    // An output MessageBuffer has dequeued something this cycle and there
    // is now space to enqueue a stalled message. However, we cannot wake
    // on the same cycle as the dequeue. Schedule a wake at the soonest
    // possible time (next cycle).
    scheduleEventAbsolute(clockEdge(Cycles(1)));
}

void
NetworkInterface::incrementStats(flit *t_flit)
{
    int vnet = t_flit->get_vnet();

    // Latency
    m_net_ptr->increment_received_flits(vnet);
    Tick network_delay =
        t_flit->get_dequeue_time() -
        t_flit->get_enqueue_time() - cyclesToTicks(Cycles(1));
    Tick src_queueing_delay = t_flit->get_src_delay();
    Tick dest_queueing_delay = (curTick() - t_flit->get_dequeue_time());
    Tick queueing_delay = src_queueing_delay + dest_queueing_delay;

    m_net_ptr->increment_flit_network_latency(network_delay, vnet);
    m_net_ptr->increment_flit_queueing_latency(queueing_delay, vnet);

    if (t_flit->get_type() == TAIL_ || t_flit->get_type() == HEAD_TAIL_) {
        m_net_ptr->increment_received_packets(vnet);
        m_net_ptr->increment_packet_network_latency(network_delay, vnet);
        m_net_ptr->increment_packet_queueing_latency(queueing_delay, vnet);
    }

    // Hops
    m_net_ptr->increment_total_hops(t_flit->get_route().hops_traversed);
}

/*
 * The NI wakeup checks whether there are any ready messages in the protocol
 * buffer. If yes, it picks that up, flitisizes it into a number of flits and
 * puts it into an output buffer and schedules the output link. On a wakeup
 * it also checks whether there are flits in the input link. If yes, it picks
 * them up and if the flit is a tail, the NI inserts the corresponding message
 * into the protocol buffer. It also checks for credits being sent by the
 * downstream router.
 */

void
NetworkInterface::wakeup()
{
    std::ostringstream oss;
    for (auto &oPort: outPorts) {
        oss << oPort->routerID() << "[" << oPort->printVnets() << "] ";
    }
    DPRINTF(RubyNetwork, "Network Interface %d connected to router:%s "
            "woke up. Period: %ld\n", m_id, oss.str(), clockPeriod());

    assert(curTick() == clockEdge());
    MsgPtr msg_ptr;
    Tick curTime = clockEdge();

    // Advance before retrying: a successful start removes its own entry.
    for (auto it = m_mkd_deferred_sessions.begin();
         it != m_mkd_deferred_sessions.end();) {
        const auto request = *it++;
        startMkdSession(request.first, request.second);
    }

    NodeID requested_destination;
    while (m_net_ptr->consumeMkdConnection(m_id, requested_destination)) {
        DPRINTF(MKDPTraffic,
                "NI %u received local MKDP connection request to NI %u\n",
                m_id, requested_destination);
        startMkdSession(requested_destination, 3);
    }

    // In MKDP-only mode, ordinary messages still announce the intended
    // peer and trigger the handshake, but remain queued for later delivery.
    if (m_mkd_only) {
        for (int vnet = 0; vnet < inNode_ptr.size(); ++vnet) {
            MessageBuffer *b = inNode_ptr[vnet];
            if (b == nullptr || !b->isReady(curTime))
                continue;
            MsgPtr pending_msg = b->peekMsgPtr();
            NetDest destinations = pending_msg->getDestination();
            std::vector<NodeID> dest_nodes = destinations.getAllDest();
            if (!dest_nodes.empty() && !isMkdMessage(pending_msg)) {
                const NodeID peer_router = m_net_ptr->get_router_id(
                    dest_nodes.front(), vnet);
                if (peer_router != m_net_ptr->get_router_id(m_id, vnet))
                    startMkdSession(peer_router, vnet);
            }
        }
    }

    injectOneMkdPending();
    if (!m_secure_ready.empty() &&
        flitisizeMessage(m_secure_ready.front(), 0)) {
        m_secure_ready.pop_front();
    }

    // Checking for messages coming from the protocol can pick up a
    // message/cycle for each virtual net. In MKDP-only mode ordinary
    // protocol messages remain queued and are not injected.
    for (int vnet = 0; !m_mkd_only && vnet < inNode_ptr.size(); ++vnet) {
        MessageBuffer *b = inNode_ptr[vnet];
        if (b == nullptr) {
            continue;
        }

        if (b->isReady(curTime)) { // Is there a message waiting
            msg_ptr = b->peekMsgPtr();
            if (flitisizeMessage(msg_ptr, vnet)) {
                b->dequeue(curTime);
            }
        }
    }

    scheduleOutputLink();

    // Check if there are flits stalling a virtual channel. Track if a
    // message is enqueued to restrict ejection to one message per cycle.
    checkStallQueue();

    /*********** Check the incoming flit link **********/
    DPRINTF(RubyNetwork, "Number of input ports: %d\n", inPorts.size());
    for (auto &iPort: inPorts) {
        NetworkLink *inNetLink = iPort->inNetLink();
        if (inNetLink->isReady(curTick())) {
            flit *peek_flit = inNetLink->peekLink();
            if (peek_flit &&
                (peek_flit->get_type() == TAIL_ ||
                 peek_flit->get_type() == HEAD_TAIL_) &&
                isMkdMessage(peek_flit->get_msg_ptr())) {
                const size_t pending_total =
                    m_mkd_forward_pending.size() +
                    m_mkd_local_pending.size();
                if (pending_total >= MkdPendingLimit) {
                    DPRINTF(MKDPTraffic,
                            "NI %u deferred incoming MKDP tail: "
                            "pending=%u limit=%u\n",
                            m_id, static_cast<unsigned>(pending_total),
                            static_cast<unsigned>(MkdPendingLimit));
                    continue;
                }
            }
            flit *t_flit = inNetLink->consumeLink();
            DPRINTF(RubyNetwork, "Recieved flit:%s\n", *t_flit);
            assert(t_flit->m_width == iPort->bitWidth());

            int vnet = t_flit->get_vnet();
            t_flit->set_dequeue_time(curTick());

            // If a tail flit is received, enqueue into the protocol buffers
            // if space is available. Otherwise, exchange non-tail flits for
            // credits.
            if (t_flit->get_type() == TAIL_ ||
                t_flit->get_type() == HEAD_TAIL_) {
                if (isDefaultSecureMessage(t_flit->get_msg_ptr())) {
                    const auto *msg = static_cast<const RequestMsg *>(
                        t_flit->get_msg_ptr().get());
                    if (msg->getSecureControl() == 1) {
                        m_net_ptr->completeMkdConnection(
                            m_id, msg->getRequestor().num);
                    } else if (msg->getSecureControl() == 2) {
                        m_net_ptr->completeMethod2Connection(
                            msg->getSecureID());
                    } else if (msg->getSecureControl() == 4) {
                        m_net_ptr->receiveMethod3Link(msg->getSecureID(),
                            msg->getSecureEpoch(), m_id);
                    } else if (msg->getSecureControl() == 3) {
                        sendDefaultSecurePacket(msg->getRequestor().num,
                                                msg->getSecureID(), true);
                    } else if (msg->getisMethod3()) {
                        m_net_ptr->receiveMethod3Packet(msg->getSecureID(),
                            msg->getRequestor().num, m_id);
                    } else {
                        m_net_ptr->receiveMethod2Packet(msg->getSecureID());
                    }
                    // Release network resources before local processing.
                    // Never enqueue to protocol buffers.
                    Credit *credit = new Credit(t_flit->get_vc(),
                                                true, curTick());
                    iPort->sendCredit(credit);
                    incrementStats(t_flit);
                    delete t_flit;
                } else if (isMkdMessage(t_flit->get_msg_ptr())) {
                    DPRINTF(MKDPTraffic,
                            "NI %u consumed incoming MKDP tail on vnet %d\n",
                            m_id, vnet);
                    receiveMkdMessage(t_flit->get_msg_ptr());
                    Credit *cFlit = new Credit(t_flit->get_vc(),
                                               true, curTick());
                    iPort->sendCredit(cFlit);
                    incrementStats(t_flit);
                    delete t_flit;
                } else if (!iPort->messageEnqueuedThisCycle &&
                    outNode_ptr[vnet]->areNSlotsAvailable(1, curTime)) {
                    // Space is available. Enqueue to protocol buffer.
                    outNode_ptr[vnet]->enqueue(t_flit->get_msg_ptr(), curTime,
                                               cyclesToTicks(Cycles(1)),
                                               m_net_ptr->getRandomization(),
                                               m_net_ptr->getWarmupEnabled());

                    // Simply send a credit back since we are not buffering
                    // this flit in the NI
                    Credit *cFlit = new Credit(t_flit->get_vc(),
                                               true, curTick());
                    iPort->sendCredit(cFlit);
                    // Update stats and delete flit pointer
                    incrementStats(t_flit);
                    delete t_flit;
                } else {
                    // No space available- Place tail flit in stall queue and
                    // set up a callback for when protocol buffer is dequeued.
                    // Stat update and flit pointer deletion will occur upon
                    // unstall.
                    iPort->m_stall_queue.push_back(t_flit);
                    m_stall_count[vnet]++;

                    outNode_ptr[vnet]->registerDequeueCallback([this]() {
                        dequeueCallback(); });
                }
            } else {
                // Non-tail flit. Send back a credit but not VC free signal.
                Credit *cFlit = new Credit(t_flit->get_vc(), false,
                                               curTick());
                // Simply send a credit back since we are not buffering
                // this flit in the NI
                iPort->sendCredit(cFlit);

                // Update stats and delete flit pointer.
                incrementStats(t_flit);
                delete t_flit;
            }
        }
    }

    /****************** Check the incoming credit link *******/

    for (auto &oPort: outPorts) {
        CreditLink *inCreditLink = oPort->inCreditLink();
        if (inCreditLink->isReady(curTick())) {
            Credit *t_credit = (Credit*) inCreditLink->consumeLink();
            outVcState[t_credit->get_vc()].increment_credit();
            if (t_credit->is_free_signal()) {
                outVcState[t_credit->get_vc()].setState(IDLE_,
                    curTick());
            }
            delete t_credit;
        }
    }


    // It is possible to enqueue multiple outgoing credit flits if a message
    // was unstalled in the same cycle as a new message arrives. In this
    // case, we should schedule another wakeup to ensure the credit is sent
    // back.
    for (auto &iPort: inPorts) {
        if (iPort->outCreditQueue()->getSize() > 0) {
            DPRINTF(RubyNetwork, "Sending a credit %s via %s at %ld\n",
            *(iPort->outCreditQueue()->peekTopFlit()),
            iPort->outCreditLink()->name(), clockEdge(Cycles(1)));
            iPort->outCreditLink()->
                scheduleEventAbsolute(clockEdge(Cycles(1)));
        }
    }
    checkReschedule();
}

void
NetworkInterface::resetMkdSession(NodeID peer)
{
    m_mkd_sessions.erase(peer);
    m_mkd_paths.erase(peer);
}

void
NetworkInterface::requestMkdSession(NodeID destination)
{
    m_net_ptr->requestMkdConnection(m_id, destination);
}

void
NetworkInterface::checkStallQueue()
{
    // Check all stall queues.
    // There is one stall queue for each input link
    for (auto &iPort: inPorts) {
        iPort->messageEnqueuedThisCycle = false;
        Tick curTime = clockEdge();

        if (!iPort->m_stall_queue.empty()) {
            for (auto stallIter = iPort->m_stall_queue.begin();
                 stallIter != iPort->m_stall_queue.end(); ) {
                flit *stallFlit = *stallIter;
                int vnet = stallFlit->get_vnet();

                // If we can now eject to the protocol buffer,
                // send back credits
                if (outNode_ptr[vnet]->areNSlotsAvailable(1,
                    curTime)) {
                    outNode_ptr[vnet]->enqueue(stallFlit->get_msg_ptr(),
                        curTime, cyclesToTicks(Cycles(1)),
                        m_net_ptr->getRandomization(),
                        m_net_ptr->getWarmupEnabled());

                    // Send back a credit with free signal now that the
                    // VC is no longer stalled.
                    Credit *cFlit = new Credit(stallFlit->get_vc(), true,
                                                   curTick());
                    iPort->sendCredit(cFlit);

                    // Update Stats
                    incrementStats(stallFlit);

                    // Flit can now safely be deleted and removed from stall
                    // queue
                    delete stallFlit;
                    iPort->m_stall_queue.erase(stallIter);
                    m_stall_count[vnet]--;

                    // If there are no more stalled messages for this vnet, the
                    // callback on it's MessageBuffer is not needed.
                    if (m_stall_count[vnet] == 0)
                        outNode_ptr[vnet]->unregisterDequeueCallback();

                    iPort->messageEnqueuedThisCycle = true;
                    break;
                } else {
                    ++stallIter;
                }
            }
        }
    }
}

// Embed the protocol message into flits
bool
NetworkInterface::flitisizeMessage(MsgPtr msg_ptr, int vnet)
{
    Message *net_msg_ptr = msg_ptr.get();
    NetDest net_msg_dest = net_msg_ptr->getDestination();

    // gets all the destinations associated with this message.
    std::vector<NodeID> dest_nodes = net_msg_dest.getAllDest();

    if (!m_net_ptr->explicitMkdOnly() &&
        !isDefaultSecureMessage(msg_ptr) &&
        !isMkdMessage(msg_ptr) && !dest_nodes.empty()) {
        const NodeID destination = dest_nodes.front();
        const NodeID peer_router = m_net_ptr->get_router_id(destination, vnet);
        if (peer_router != m_net_ptr->get_router_id(m_id, vnet))
            startMkdSession(peer_router, vnet);
    } else if (isMkdMessage(msg_ptr)) {
        auto *mkd = dynamic_cast<RequestMsg *>(msg_ptr.get());
        DPRINTF(MKDPTraffic, "NI %u injecting MKDP on vnet %d: %s\n",
                m_id, vnet, describeMkd(*mkd, "MKDP").c_str());
    }

    // Number of flits is dependent on the link bandwidth available.
    // This is expressed in terms of bytes/cycle or the flit size
    OutputPort *oPort = getOutportForVnet(vnet);
    assert(oPort);
    const auto *secure_msg =
        dynamic_cast<const RequestMsg *>(msg_ptr.get());
    // Control packets occupy exactly one flit at the configured width.
    const int wire_msg_size = secure_msg &&
        secure_msg->getSecureControl() != 0 &&
        secure_msg->getSecureControl() != 4 ? oPort->bitWidth() :
        (isMkdMessage(msg_ptr) || isDefaultSecureMessage(msg_ptr)) ?
        MkdPayloadSize :
        m_net_ptr->MessageSizeType_to_int(net_msg_ptr->getMessageSize());
    int num_flits = (int)divCeil((float) wire_msg_size,
                                 (float)oPort->bitWidth());

    DPRINTF(RubyNetwork, "Message Size:%d vnet:%d bitWidth:%d\n",
        wire_msg_size, vnet, oPort->bitWidth());

    // loop to convert all multicast messages into unicast messages
    for (int ctr = 0; ctr < dest_nodes.size(); ctr++) {

        // this will return a free output virtual channel
        int vc = calculateVC(vnet);

        if (vc == -1) {
            return false ;
        }
        MsgPtr new_msg_ptr = msg_ptr->clone();
        NodeID destID = dest_nodes[ctr];

        Message *new_net_msg_ptr = new_msg_ptr.get();
        if (dest_nodes.size() > 1) {
            NetDest personal_dest(m_net_ptr->getRubySystem());
            for (int m = 0; m < (int) MachineType_NUM; m++) {
                if ((destID >= MachineType_base_number((MachineType) m)) &&
                    destID < MachineType_base_number((MachineType) (m+1))) {
                    // calculating the NetDest associated with this destID
                    personal_dest.clear();
                    MachineID
                        tempID; // because ISO C++ forbids compound-literals...
                    tempID.type = (MachineType)m;
                    tempID.num =
                        destID - MachineType_base_number((MachineType)m);
                    personal_dest.add(tempID);
                    new_net_msg_ptr->getDestination() = personal_dest;
                    break;
                }
            }
            net_msg_dest.removeNetDest(personal_dest);
            // removing the destination from the original message to reflect
            // that a message with this particular destination has been
            // flitisized and an output vc is acquired
            net_msg_ptr->getDestination().removeNetDest(personal_dest);
        }

        // Embed Route into the flits
        // NetDest format is used by the routing table
        // Custom routing algorithms just need destID

        RouteInfo route;
        route.vnet = vnet;
        route.net_dest = new_net_msg_ptr->getDestination();
        route.src_ni = m_id;
        route.src_router = oPort->routerID();
        route.dest_ni = destID;
        route.dest_router = m_net_ptr->get_router_id(destID, vnet);

        // initialize hops_traversed to -1
        // so that the first router increments it to 0
        route.hops_traversed = -1;

        m_net_ptr->increment_injected_packets(vnet);
        m_net_ptr->update_traffic_distribution(route);
        int packet_id = m_net_ptr->getNextPacketID();
        for (int i = 0; i < num_flits; i++) {
            m_net_ptr->increment_injected_flits(vnet);
            flit *fl = new flit(packet_id,
                i, vc, vnet, route, num_flits, new_msg_ptr,
                wire_msg_size,
                oPort->bitWidth(), curTick());

            fl->set_src_delay(curTick() - msg_ptr->getTime());
            niOutVcs[vc].insert(fl);
        }

        m_ni_out_vcs_enqueue_time[vc] = curTick();
        outVcState[vc].setState(ACTIVE_, curTick());
    }
    return true ;
}

// Looking for a free output vc
int
NetworkInterface::calculateVC(int vnet)
{
    for (int i = 0; i < m_vc_per_vnet; i++) {
        int delta = m_vc_allocator[vnet];
        m_vc_allocator[vnet]++;
        if (m_vc_allocator[vnet] == m_vc_per_vnet)
            m_vc_allocator[vnet] = 0;

        if (outVcState[(vnet*m_vc_per_vnet) + delta].isInState(
                    IDLE_, curTick())) {
            vc_busy_counter[vnet] = 0;
            return ((vnet*m_vc_per_vnet) + delta);
        }
    }

    vc_busy_counter[vnet] += 1;
    panic_if(vc_busy_counter[vnet] > m_deadlock_threshold,
        "%s: Possible network deadlock in vnet: %d at time: %llu \n",
        name(), vnet, curTick());

    return -1;
}

void
NetworkInterface::scheduleOutputPort(OutputPort *oPort)
{
   int vc = oPort->vcRoundRobin();

   for (int i = 0; i < niOutVcs.size(); i++) {
       vc++;
       if (vc == niOutVcs.size())
           vc = 0;

       int t_vnet = get_vnet(vc);
       if (oPort->isVnetSupported(t_vnet)) {
           // model buffer backpressure
           if (niOutVcs[vc].isReady(curTick()) &&
               outVcState[vc].has_credit()) {

               bool is_candidate_vc = true;
               int vc_base = t_vnet * m_vc_per_vnet;

               if (m_net_ptr->isVNetOrdered(t_vnet)) {
                   for (int vc_offset = 0; vc_offset < m_vc_per_vnet;
                        vc_offset++) {
                       int t_vc = vc_base + vc_offset;
                       if (niOutVcs[t_vc].isReady(curTick())) {
                           if (m_ni_out_vcs_enqueue_time[t_vc] <
                               m_ni_out_vcs_enqueue_time[vc]) {
                               is_candidate_vc = false;
                               break;
                           }
                       }
                   }
               }
               if (!is_candidate_vc)
                   continue;

               // Update the round robin arbiter
               oPort->vcRoundRobin(vc);

               outVcState[vc].decrement_credit();

               // Just removing the top flit
               flit *t_flit = niOutVcs[vc].getTopFlit();
               t_flit->set_time(clockEdge(Cycles(1)));

               // Scheduling the flit
               scheduleFlit(t_flit);

               if (t_flit->get_type() == TAIL_ ||
                  t_flit->get_type() == HEAD_TAIL_) {
                   m_ni_out_vcs_enqueue_time[vc] = Tick(INFINITE_);
               }

               // Done with this port, continue to schedule
               // other ports
               return;
           }
       }
   }
}



/** This function looks at the NI buffers
 *  if some buffer has flits which are ready to traverse the link in the next
 *  cycle, and the downstream output vc associated with this flit has buffers
 *  left, the link is scheduled for the next cycle
 */

void
NetworkInterface::scheduleOutputLink()
{
    // Schedule each output link
    for (auto &oPort: outPorts) {
        scheduleOutputPort(oPort);
    }
}

NetworkInterface::InputPort *
NetworkInterface::getInportForVnet(int vnet)
{
    for (auto &iPort : inPorts) {
        if (iPort->isVnetSupported(vnet)) {
            return iPort;
        }
    }

    return nullptr;
}

/*
 * This function returns the outport which supports the given vnet.
 * Currently, HeteroGarnet does not support multiple outports to
 * support same vnet. Thus, this function returns the first-and
 * only outport which supports the vnet.
 */
NetworkInterface::OutputPort *
NetworkInterface::getOutportForVnet(int vnet)
{
    for (auto &oPort : outPorts) {
        if (oPort->isVnetSupported(vnet)) {
            return oPort;
        }
    }

    return nullptr;
}
void
NetworkInterface::scheduleFlit(flit *t_flit)
{
    OutputPort *oPort = getOutportForVnet(t_flit->get_vnet());

    if (oPort) {
        DPRINTF(RubyNetwork, "Scheduling at %s time:%ld flit:%s Message:%s\n",
        oPort->outNetLink()->name(), clockEdge(Cycles(1)),
        *t_flit, *(t_flit->get_msg_ptr()));
        oPort->outFlitQueue()->insert(t_flit);
        oPort->outNetLink()->scheduleEventAbsolute(clockEdge(Cycles(1)));
        return;
    }

    panic("No output port found for vnet:%d\n", t_flit->get_vnet());
    return;
}

int
NetworkInterface::get_vnet(int vc)
{
    for (int i = 0; i < m_virtual_networks; i++) {
        if (vc >= (i*m_vc_per_vnet) && vc < ((i+1)*m_vc_per_vnet)) {
            return i;
        }
    }
    fatal("Could not determine vc");
}


// Wakeup the NI in the next cycle if there are waiting
// messages in the protocol buffer, or waiting flits in the
// output VC buffer.
// Also check if we have to reschedule because of a clock period
// difference.
void
NetworkInterface::checkReschedule()
{
    if (!m_secure_ready.empty() || !m_mkd_deferred_sessions.empty() ||
        !m_mkd_forward_pending.empty() || !m_mkd_local_pending.empty()) {
        scheduleEvent(Cycles(1));
        return;
    }

    for (const auto& it : inNode_ptr) {
        if (it == nullptr) {
            continue;
        }

        while (it->isReady(clockEdge())) { // Is there a message waiting
            scheduleEvent(Cycles(1));
            return;
        }
    }

    for (auto& ni_out_vc : niOutVcs) {
        if (ni_out_vc.isReady(clockEdge(Cycles(1)))) {
            scheduleEvent(Cycles(1));
            return;
        }
    }

    // Check if any input links have flits to be popped.
    // This can happen if the links are operating at
    // a higher frequency.
    for (auto &iPort : inPorts) {
        NetworkLink *inNetLink = iPort->inNetLink();
        if (inNetLink->isReady(curTick())) {
            scheduleEvent(Cycles(1));
            return;
        }
    }

    for (auto &oPort : outPorts) {
        CreditLink *inCreditLink = oPort->inCreditLink();
        if (inCreditLink->isReady(curTick())) {
            scheduleEvent(Cycles(1));
            return;
        }
    }
}

void
NetworkInterface::print(std::ostream& out) const
{
    out << "[Network Interface]";
}

bool
NetworkInterface::functionalRead(Packet *pkt, WriteMask &mask)
{
    bool read = false;
    for (auto& ni_out_vc : niOutVcs) {
        if (ni_out_vc.functionalRead(pkt, mask))
            read = true;
    }

    for (auto &oPort: outPorts) {
        if (oPort->outFlitQueue()->functionalRead(pkt, mask))
            read = true;
    }

    return read;
}

uint32_t
NetworkInterface::functionalWrite(Packet *pkt)
{
    uint32_t num_functional_writes = 0;
    for (auto& ni_out_vc : niOutVcs) {
        num_functional_writes += ni_out_vc.functionalWrite(pkt);
    }

    for (auto &oPort: outPorts) {
        num_functional_writes += oPort->outFlitQueue()->functionalWrite(pkt);
    }
    return num_functional_writes;
}

int
NetworkInterface::MachineType_base_number(const MachineType& obj)
{
    return m_net_ptr->getRubySystem()->MachineType_base_number(obj);
}

} // namespace garnet
} // namespace ruby
} // namespace gem5

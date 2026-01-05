/*
 * Copyright (c) 2024 NS-3 Security Extension Project
 *
 * This program is free software; you can redistribute it and/or modify.
 *
 * Author: Oded Ofek <odedofek2@gmail.com>
 * Architect: NS3 OLSR E-SVM Architect
 */

#ifndef OLSR_DEFENSE_STRATEGY_H
#define OLSR_DEFENSE_STRATEGY_H

#include "ns3/object.h"
#include "ns3/packet.h"
#include "ns3/ipv4-address.h"
#include "olsr-header.h"

namespace ns3 {
namespace olsr {

// Forward declaration to avoid circular dependency
class RoutingProtocol;

/**
 * \ingroup olsr
 * \brief Abstract base class for OLSR security mechanisms.
 *
 * This class implements the Strategy Design Pattern, allowing the OLSR routing protocol
 * to utilize interchangeable security modules (e.g., E-SVM, Watchdog, Trust Models)
 * without modifying the core protocol logic.
 *
 * Designed to support Cross-Layer information retrieval (PHY/MAC stats via Packet Tags)
 * and providing hooks for critical protocol events.
 */
class OlsrDefenseStrategy : public Object
{
public:
  /**
   * \brief Get the type ID.
   * \return the object TypeId
   */
  static TypeId GetTypeId (void);

  /**
   * \brief Virtual destructor.
   */
  virtual ~OlsrDefenseStrategy () {}

  /**
   * \brief Initialize the defense module and link it to the routing protocol.
   * * This method performs Dependency Injection, allowing the defense strategy
   * to access the internal state of the OLSR protocol (e.g., Routing Table, Neighbor Set)
   * if necessary for advanced decision making.
   *
   * \param proto Pointer to the main OLSR RoutingProtocol instance.
   */
  virtual void Setup (RoutingProtocol* proto) = 0;

  /**
   * \brief The core decision method: Is this neighbor malicious?
   * * This method is called by the routing protocol before trusting a node
   * (e.g., during MPR selection or Route Calculation).
   *
   * \param addr The IPv4 address of the neighbor being evaluated.
   * \return true if the node is classified as malicious and should be isolated.
   */
  virtual bool IsMalicious (Ipv4Address addr) = 0;

  // -------------------------------------------------------------------------
  // Data Collection Hooks (Sensors)
  // -------------------------------------------------------------------------

  /**
   * \brief Hook called upon receiving a HELLO message.
   * * Useful for tracking node presence, jitter calculation, and link symmetry.
   * The raw Packet is provided to allow extraction of PHY/MAC layer tags (RSSI, SINR).
   *
   * \param packet The raw received packet (containing Cross-Layer tags).
   * \param msg The OLSR message header (contains Originator Address).
   * \param hello The parsed HELLO message content.
   */
  virtual void OnRecvHello (Ptr<const Packet> packet, 
                            const MessageHeader& msg, 
                            const MessageHeader::Hello& hello) = 0;

  /**
   * \brief Hook called upon receiving a TC (Topology Control) message.
   * * Useful for detecting Wormhole attacks (fake topology advertisements)
   * and verifying consistency with the known network graph.
   *
   * \param packet The raw received packet.
   * \param msg The OLSR message header.
   * \param tc The parsed TC message content.
   */
  virtual void OnRecvTc (Ptr<const Packet> packet, 
                         const MessageHeader& msg, 
                         const MessageHeader::Tc& tc) = 0;

  /**
   * \brief Hook called when a packet is successfully forwarded to a next hop.
   * * Used to update trust metrics (Positive feedback).
   *
   * \param packet The packet that was sent.
   * \param dest The IPv4 address of the next hop node.
   */
  virtual void OnPacketSent (Ptr<const Packet> packet, Ipv4Address dest) = 0;

  /**
   * \brief Hook called when a packet drop is reported by the MAC layer.
   * * Used to detect Blackhole behavior (Negative feedback).
   *
   * \param packet The packet that was dropped.
   * \param dest The IPv4 address of the next hop that failed to receive/forward.
   */
  virtual void OnPacketDrop (Ptr<const Packet> packet, Ipv4Address dest) = 0;
};

/**
 * \ingroup olsr
 * \brief A Null Object implementation of the defense strategy.
 *
 * This class serves as the default "No-Op" security module. It ensures that
 * the OLSR protocol can run without a specific defense configured, preventing
 * null pointer exceptions and minimizing runtime overhead when security is disabled.
 */
class OlsrDefenseNull : public OlsrDefenseStrategy
{
public:
  /**
   * \brief Get the type ID.
   * \return the object TypeId
   */
  static TypeId GetTypeId (void);

  virtual void Setup (RoutingProtocol* proto) override 
  { 
    // No initialization needed for Null strategy
  }

  virtual bool IsMalicious (Ipv4Address addr) override 
  { 
    // Default behavior: Trust everyone (Standard OLSR behavior)
    return false; 
  }

  virtual void OnRecvHello (Ptr<const Packet> packet, 
                            const MessageHeader& msg, 
                            const MessageHeader::Hello& hello) override {}

  virtual void OnRecvTc (Ptr<const Packet> packet, 
                         const MessageHeader& msg, 
                         const MessageHeader::Tc& tc) override {}

  virtual void OnPacketSent (Ptr<const Packet> packet, Ipv4Address dest) override {}

  virtual void OnPacketDrop (Ptr<const Packet> packet, Ipv4Address dest) override {}
};

} // namespace olsr
} // namespace ns3

#endif // OLSR_DEFENSE_STRATEGY_H
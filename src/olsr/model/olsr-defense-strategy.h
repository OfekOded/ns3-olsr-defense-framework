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

// Forward declaration to avoid circular dependencies
class RoutingProtocol;

/**
 * \ingroup olsr
 * \brief Abstract base class for OLSR security mechanisms.
 *
 * This class defines the interface for implementing defense strategies
 * such as E-SVM, Watchdog, or Deep Learning models. It hooks into
 * key OLSR events (Hello, TC, Packet Forwarding) to collect data
 * and enforce security decisions.
 */
class OlsrDefenseStrategy : public Object
{
public:
  /**
   * \brief Get the TypeId for this class.
   * \return The TypeId.
   */
  static TypeId GetTypeId (void);

  /**
   * \brief Initialize the defense strategy.
   * \param proto Pointer to the main OLSR RoutingProtocol instance.
   *
   * Allows the defense module to access internal OLSR state if necessary.
   */
  virtual void Setup (RoutingProtocol* proto) = 0;

  /**
   * \brief specific check to determine if a node is flagged as malicious.
   * \param addr The IPv4 address of the node to check.
   * \return True if the node is considered malicious, False otherwise.
   */
  virtual bool IsMalicious (Ipv4Address addr) = 0;

  /**
   * \brief Hook called when a HELLO message is received.
   * \param packet The raw packet (allows access to WifiTags/SNR).
   * \param msg The OLSR message header.
   * \param hello The parsed HELLO message content.
   */
  virtual void OnRecvHello (Ptr<const Packet> packet, const MessageHeader& msg, const MessageHeader::Hello& hello) = 0;

  /**
   * \brief Hook called when a TC (Topology Control) message is received.
   * \param packet The raw packet (allows access to WifiTags/SNR).
   * \param msg The OLSR message header.
   * \param tc The parsed TC message content.
   */
  virtual void OnRecvTc (Ptr<const Packet> packet, const MessageHeader& msg, const MessageHeader::Tc& tc) = 0;

  /**
   * \brief Hook called when a packet is successfully forwarded to a neighbor.
   * \param packet The packet being sent.
   * \param dest The next-hop destination address.
   */
  virtual void OnPacketSent (Ptr<const Packet> packet, Ipv4Address dest) = 0;

  /**
   * \brief Hook called when a packet is dropped (e.g., queue full, no route).
   * \param packet The packet being dropped.
   * \param dest The intended destination or next-hop.
   */
  virtual void OnPacketDrop (Ptr<const Packet> packet, Ipv4Address dest) = 0;
};

/**
 * \ingroup olsr
 * \brief A "Null" defense strategy that trusts all nodes.
 *
 * This is the default behavior. It effectively disables security checks,
 * preserving standard OLSR functionality.
 */
class OlsrDefenseNull : public OlsrDefenseStrategy
{
public:
  static TypeId GetTypeId (void);

  virtual void Setup (RoutingProtocol* proto) override 
  { 
    // No initialization needed for Null strategy
  }

  virtual bool IsMalicious (Ipv4Address addr) override 
  { 
    // Trust all nodes by default
    return false; 
  }

  virtual void OnRecvHello (Ptr<const Packet> packet, const MessageHeader& msg, const MessageHeader::Hello& hello) override 
  {
    // Passive: Do nothing
  }

  virtual void OnRecvTc (Ptr<const Packet> packet, const MessageHeader& msg, const MessageHeader::Tc& tc) override 
  {
    // Passive: Do nothing
  }

  virtual void OnPacketSent (Ptr<const Packet> packet, Ipv4Address dest) override 
  {
    // Passive: Do nothing
  }

  virtual void OnPacketDrop (Ptr<const Packet> packet, Ipv4Address dest) override 
  {
    // Passive: Do nothing
  }
};

} // namespace olsr
} // namespace ns3

#endif // OLSR_DEFENSE_STRATEGY_H
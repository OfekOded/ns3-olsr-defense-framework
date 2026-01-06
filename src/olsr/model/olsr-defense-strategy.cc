#include "olsr-defense-strategy.h"
#include "ns3/log.h"
#include "ns3/type-id.h"

namespace ns3 {
namespace olsr {

NS_LOG_COMPONENT_DEFINE ("OlsrDefenseStrategy");

NS_OBJECT_ENSURE_REGISTERED (OlsrDefenseStrategy);
NS_OBJECT_ENSURE_REGISTERED (OlsrDefenseNull);

TypeId
OlsrDefenseStrategy::GetTypeId (void)
{
  static TypeId tid = TypeId ("ns3::olsr::OlsrDefenseStrategy")
    .SetParent<Object> ()
    .SetGroupName ("Olsr");
  return tid;
}

TypeId
OlsrDefenseNull::GetTypeId (void)
{
  static TypeId tid = TypeId ("ns3::olsr::OlsrDefenseNull")
    .SetParent<OlsrDefenseStrategy> ()
    .AddConstructor<OlsrDefenseNull> () 
    .SetGroupName ("Olsr");
  return tid;
}

} // namespace olsr
} // namespace ns3
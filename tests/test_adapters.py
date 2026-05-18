"""Round-trip tests for each vendor adapter."""
from firewall_framework.adapters import get_adapter
from firewall_framework.core.models import Action, Protocol


IPTABLES_SAMPLE = """
*filter
:INPUT DROP [0:0]
-A INPUT -p tcp -s 10.0.0.0/24 --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
COMMIT
"""

ASA_SAMPLE = """
access-list OUTSIDE_IN extended permit tcp any host 10.0.0.5 eq 443
access-list OUTSIDE_IN extended deny ip any any log
"""

PFSENSE_SAMPLE = """
<pfsense>
  <filter>
    <rule>
      <type>pass</type>
      <descr>allow-ssh</descr>
      <direction>in</direction>
      <protocol>tcp</protocol>
      <source><network>10.0.0.0/24</network></source>
      <destination><any/><port>22</port></destination>
      <log/>
    </rule>
  </filter>
</pfsense>
"""

FORTI_SAMPLE = """
config firewall policy
    edit 1
        set name "allow-web"
        set srcintf "wan1"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
        set logtraffic all
    next
end
"""


def test_iptables_parse_count():
    rs = get_adapter("iptables").parse(IPTABLES_SAMPLE)
    assert len(rs) == 3
    assert any(r.action == Action.ALLOW for r in rs)


def test_iptables_roundtrip_generates_lines():
    adapter = get_adapter("iptables")
    rs = adapter.parse(IPTABLES_SAMPLE)
    out = adapter.generate(rs)
    assert "*filter" in out
    assert "COMMIT" in out


def test_asa_parse():
    rs = get_adapter("asa").parse(ASA_SAMPLE)
    assert len(rs) == 2
    assert rs[0].action == Action.ALLOW
    assert rs[1].action == Action.DENY


def test_pfsense_parse():
    rs = get_adapter("pfsense").parse(PFSENSE_SAMPLE)
    assert len(rs) == 1
    assert rs[0].action == Action.ALLOW
    assert rs[0].protocol == Protocol.TCP


def test_fortigate_parse():
    rs = get_adapter("fortigate").parse(FORTI_SAMPLE)
    assert len(rs) == 1
    assert rs[0].action == Action.ALLOW
    assert rs[0].logging is True


def test_cross_vendor_conversion():
    """ASA -> iptables should round-trip without raising."""
    asa = get_adapter("asa").parse(ASA_SAMPLE)
    text = get_adapter("iptables").generate(asa)
    assert "ACCEPT" in text or "DROP" in text

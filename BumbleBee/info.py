import scapy.all as scapy

def get_network_type(pkt):
    """Analyzes a Beacon or Probe Response packet to determine network security type."""
    if pkt.haslayer(scapy.Dot11):
        if pkt.FCfield & 0x40:  # The WEP bit is set
            return "WEP"

    has_rsn = False
    has_wpa = False
    is_wpa3 = False

    elt = pkt.getlayer(scapy.Dot11Elt)
    while elt:
        if elt.ID == 48:  # RSN IE (WPA2/WPA3)
            has_rsn = True
            try:
                rsn_layer = pkt[scapy.Dot11EltRSN]
                if hasattr(rsn_layer, 'akm_suites'):
                    for akm in rsn_layer.akm_suites:
                        akm_str = str(akm).lower()
                        # WPA3 uses AKM selectors 8 (SAE) or 9 (Suite B)
                        if '00:0f:ac:8' in akm_str or 'sae' in akm_str or '00:0f:ac:08' in akm_str:
                            is_wpa3 = True
                            break
                        elif '00:0f:ac:9' in akm_str or 'suite b' in akm_str or '00:0f:ac:09' in akm_str:
                            is_wpa3 = True
                            break
            except Exception:
                pass
        elif elt.ID == 221:  # Vendor Specific (Legacy WPA)
            if len(elt.info) >= 4 and elt.info[:4] == b'\x00\x50\xf2\x01':
                has_wpa = True
        
        elt = elt.payload

    if is_wpa3:
        return "WPA3"
    elif has_rsn:
        return "WPA2"
    elif has_wpa:
        return "WPA"
    else:
        return "Open"

def is_pmf_required(pkt):
    """Determines True if PMF is required (secure), False otherwise."""
    if not pkt.haslayer(scapy.Dot11EltRSN):
        return False
    try:
        rsn_layer = pkt[scapy.Dot11EltRSN]
        # Scapy uses 'cap' or 'capabilities' depending on the version
        caps = getattr(rsn_layer, 'capabilities', getattr(rsn_layer, 'cap', 0))
        # Bit 1 (0x02) means Management Frame Protection Required
        return bool(caps & 0x02)
    except Exception:
        return False
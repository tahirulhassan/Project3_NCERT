"""
oui_lookup.py
Offline OUI (Organizationally Unique Identifier) lookup.
Maps the first 3 octets of a MAC address to a manufacturer name.
This is a small, common-vendor subset for demo/assignment purposes;
it can be extended with the full IEEE OUI database if needed.
"""

OUI_DB = {
    "FC:11:93": "Apple, Inc.",
    "08:97:34": "Samsung Electronics",
    "E8:CF:83": "Espressif Systems (IoT device)",
    "B0:5C:DA": "Intel Corporate",
    "00:1A:2B": "Cisco Systems",
    "3C:5A:B4": "Google, Inc.",
    "A4:C3:F0": "Intel Corporate",
    "DC:A6:32": "Raspberry Pi Foundation",
    "B8:27:EB": "Raspberry Pi Foundation",
    "F0:18:98": "Apple, Inc.",
    "70:B3:D5": "TP-Link Technologies",
    "00:50:56": "VMware, Inc. (Virtual Machine)",
    "08:00:27": "Oracle VirtualBox (Virtual Machine)",
    "00:0C:29": "VMware, Inc. (Virtual Machine)",
    "AC:DE:48": "Private / Locally Administered",
}


def lookup_vendor(mac_address: str) -> str:
    """Return a best-effort vendor name for a given MAC address."""
    if not mac_address or len(mac_address) < 8:
        return "Unknown"

    prefix = mac_address.upper()[0:8]

    # Locally administered addresses (2nd hex digit is x2, x6, xA, xE)
    # indicate randomized / privacy MACs rather than a real vendor.
    second_char = prefix[1]
    if second_char in ("2", "6", "A", "E"):
        return "Randomized / Private Address"

    return OUI_DB.get(prefix, "Unknown Vendor")

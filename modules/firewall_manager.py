import platform

# Set to True for live demos on internal networks (10.x / 192.168.x)
# so the IPS actually flags attacker IPs on the same LAN.
DEMO_MODE = True

WHITELIST_IPS = {
    "127.0.0.1",
    "0.0.0.0",
    "255.255.255.255",
    "8.8.8.8",
    "8.8.4.4",
    "Unknown",
    "unknown"
}

def is_whitelisted(ip_address: str) -> bool:
    """Check if the IP is in our safe list."""
    if not ip_address:
        return True
    if ip_address in WHITELIST_IPS:
        return True
    # In demo mode, don't blanket-whitelist entire internal subnets
    if not DEMO_MODE:
        if ip_address.startswith("192.168.") or ip_address.startswith("10."):
            return True
    return False

def generate_firewall_command(ip_address: str) -> str:
    """Generate the OS-specific firewall command for simulating the block."""
    os_name = platform.system().lower()
    
    if os_name == "windows":
        return f'netsh advfirewall firewall add rule name="AURA_BLOCK_{ip_address}" dir=in action=block remoteip={ip_address}'
    elif os_name == "linux":
        return f'sudo iptables -A INPUT -s {ip_address} -j DROP'
    elif os_name == "darwin":
        # macOS uses pf, a basic dummy command
        return f'echo "block drop from {ip_address} to any" | sudo pfctl -a com.apple/aura -f -'
    else:
        return f'# OS unrecognized. Block {ip_address} manually.'

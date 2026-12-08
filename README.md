# Network Telescope - Capturing Node
Records the traffic to the darknet addresses routed to it and sends the PCAPs to the processing node.

## Setup
### 0. Prerequisites (before you start)
- **This machine:** an Ubuntu or Debian with root access. The darknet addresses must already be routed to it.
- **The processing node** is set up already, and you can run commands there. You also need its public IPv4 address.

### 1. Clone the repository
```bash
sudo git clone https://github.com/network-telescope-project/capturing-node.git /opt/network-telescope
cd /opt/network-telescope
```
The services run as the user `nt-capture`, which cannot read `/home` or `/root`, so the repository must be outside them.

### 2. Run the setup
```bash
sudo ./scripts/setup.sh
```
It runs in 12 numbered steps. The output of the tools (apt, the compiler, systemctl) goes to `/var/log/nt-setup.log`, not to the terminal. If a step fails, the script stops and prints the end of that log.

It stops in a cyan **ACTION NEEDED** box (with a terminal bell) when you have to do something:

| When | What you do |
|---|---|
| First run only | Type the processing node's public IPv4. |
| Node's registration | Run the printed `add-sensor.sh` command **on the processing node**, in its repository. Paste back the `nt-tunnel ...` line it prints. |
| Host key | Compare the fingerprint shown with the one on the processing node: `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Answer `y` only if they are the same. |
| Firewall| The firewall turns itself off again after 5 minutes unless you confirm. Open a **new** SSH session to this machine (keep the old one open), and answer `y` if it works. |

You can skip the first two (`x`, `s`) and re-run the setup later.

The script also:
- installs required packages;
- builds the responder from `responder/src`;
- detects the capture interface and the routed darknet addresses;
- draws which addresses are answered (the branches / responder modes);
- installs and enables the systemd services.

Re-running the script is safe. It keeps the settings file, the keys and the branches. It only fills in what is missing and updates the services.

### 3. Reboot (needed only if the setup says so)
The first run adds CPU isolation to the kernel boot parameters (only if node has >2 CPUs), which takes effect only after a reboot:
```bash
sudo reboot
```

### 4. Start and check
It starts whatever is not running and performs sanity checks.
```bash
sudo ./scripts/start.sh
```

### Settings: `/etc/network-telescope/capturing-node.env`
The setup creates this file from `.env.example` and fills it in. The services read it only when they start.

**After a change, re-run `sudo ./scripts/setup.sh`.** It checks the values and lists which running services to restart.

| Setting | Set by | Change it when |
|---|---|---|
| `REMOTE_HOST` | you (first run) | The processing node's public IPv4 changes. |
| `INTERFACE` | setup (detected) | The darknet traffic arrives on another interface. |
| `DARKNET_NETS` | setup (the interface's public addresses) | Addresses or prefixes are routed here that the interface does not show. Add them, comma separated (e.g. `198.51.100.42,66.245.204.0/23`). |
| `MGMT_ADDR` | setup (detected) | Detection failed. This is the machine's own address: SSH is open only there, and it is not captured. |
| `RESPONDER_MODE` | `dry-run` | `off`: the answered addresses stay silent. `dry-run`: the responder decides and logs but sends nothing. `live`: it answers. See `responder/README.md`. |
| `RESPONDER_MAX_PPS`, `RESPONDER_MAX_CONNS` | 2000, 250000 | The darknet is much bigger (caps on packets per second and on open connections). |
| `RING_BUFFER_SIZE` | 24 | The maximum number of PCAPs kept here, one per `DURATION` (3600 s). If the transfer stops, the oldest are deleted untransferred. Raise it if the disk allows; `0` means no limit, and the disk can fill up. |

Do not edit the rest. The setup writes it.

The branches (responding modes) are drawn once and must stay the same for the whole measurement. `--redraw-branches` draws them again: use it if you wish to change the original draw, **only before a measurement starts**.

### Updating
```bash
cd /opt/network-telescope && sudo git pull
sudo ./scripts/setup.sh        # rebuilds the responder if its sources changed, then lists what to restart
sudo ./scripts/start.sh
```

## Where to look
- **Setup tool output:** `/var/log/nt-setup.log`
- **Services:** `journalctl -u nt-capture`, `-u nt-file-detector`, `-u nt-sweep`, `-u nt-responder`, `-u nt-wstunnel`, `-u wg-quick@wg-nt`
- **Tunnel:** `sudo wg show wg-nt`
- **PCAPs waiting for the transfer:** `/var/lib/network-telescope/data/raw`

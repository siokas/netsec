# dns-override-spike

Throwaway probe, not part of the workspace and deleted once section 11 of the DNS resolver spec is written. `dump` prints the DNS-related dynamic-store keys; `serve --layout <supplemental|replace-primary>` runs a loopback UDP relay on 127.0.0.1:53 that logs each query and forwards it to the network's DNS server, and adds a temporary dynamic-store DNS override so the Mac uses the relay. It never writes routing keys or saved configuration. To remove the override by hand: `sudo killall dns-override-spike` (macOS drops the temporary key when the process exits).

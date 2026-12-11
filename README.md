# Ctrlable Home Assistant Add-ons

[![Add repository to HA](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FCtrlable%2Fha-addon)

## Add-ons in this repository

### [Ctrlable Agent](./ctrlable)

Connects your Home Assistant to the Ctrlable remote management platform via a secure WireGuard VPN tunnel.

### [Ctrlable DALI Bridge](./ctrlable_dali_proxy)

Puts the admin UI of one or more DALI bridges in the sidebar, through ingress —
no separate IP to remember and no second password prompt.

### [Ctrlable Orchestrator](./ctrlable_orchestrator)

Puts the Ctrlable Orchestrator (appliance provisioner) in the sidebar, through
ingress. Auto-discovers the orchestrator on the site LAN — no IP to enter, and
it keeps working after the appliance moves sites and its IP changes.

### [Ctrlable Shower Server](./ctrlable_moen_server)

Keeps U by Moen smart showers controllable from Ctrlable Pro when Moen's cloud
runs out of its shared daily message allowance. The showers and Ctrlable Pro
talk to this add-on on the site instead (needs one DNS record on the router).

### [Ctrlable Siri Bridge](./appletv_siri_bridge)

Lets Ctrlable Studio ask Siri on the site's Apple TVs, by voice or typed. The
Apple TVs pair with it as a remote, once, in the Home app. Install and pair it
from Studio (Voice, Siri on the Apple TVs). Ctrlable's copy of
[appletv-siri-voice](https://github.com/marcusadolfsson/appletv-siri-voice)
(Apache-2.0), pinned; changes there are watched in
[Ctrlable/appletv-siri-voice](https://github.com/Ctrlable/appletv-siri-voice).

**Installation:** Click the button above, or manually add `https://github.com/Ctrlable/ha-addon` as a custom repository in HA.

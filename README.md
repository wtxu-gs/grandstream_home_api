# Grandstream Home API

Python API library for Grandstream GDS372X/GDS373X/GSC356X (Door Access Devices) and GNS5004X (NAS) devices.

## Installation

```bash
pip install grandstream-home-api
```

## Usage

### GDS Door Access Devices

```python
from grandstream_home_api import GDSPhoneAPI

api = GDSPhoneAPI(
    host="192.168.1.100",
    username="admin",
    password="password",
    port=8443,
)

if api.login():
    # Get device status
    status = api.get_phone_status()

    # Unlock door
    api.unlock_door(door_id=1)

    # Get RTSP stream URL
    rtsp_url = api.get_rtsp_url()
```

### GDS/GSC Events

`parse_notification()` turns a raw webhook notification into `(kind, event)` pairs:

```python
from grandstream_home_api import parse_notification

for kind, event in parse_notification(payload):
    print(kind, event["description"])
```

The firmware code tables and the device capability model are exported as well, so
a consumer does not have to hardcode them:

```python
from grandstream_home_api import (
    ACCESS_TYPE_SLUGS,
    ALERT_TYPE_SLUGS,
    resolve_device_features,
)

features = resolve_device_features("GDS", "GDS3725")
```

`resolve_device_features()` merges the per-model capability flags, the flags
forced by the device type, and the hardware layout (door count, RTSP, touch
pass, power alert, SIP calling) into one dictionary. A model that is not listed
reports every capability, so a new device is never silently limited.
`parse_di_report()` returns the `(trigger mode, level)` pair of a digital input,
where `parse_di_level()` only returns the level.

For digital input events, `parse_di_event()` parses a biz payload into
`(port, mode slug, active)` (or None for non-DI or incomplete payloads),
`is_di_level_active()` checks a level against `DI_ACTIVE_LEVEL`, and
`resolve_di_mode_slugs()` plus `supported_di_ports()` return the mode slugs and
ports a device supports. `resolve_event_capabilities()` returns just the
boolean event gate flags (keeping every gate open for an unlisted model), to be
passed to `resolve_di_mode_slugs()` and `supported_di_ports()`.
Quick key call modes (diMode 6-9) are exported in `DI_QUICK_KEY_MODE_SLUGS`,
separately from `DI_MODE_SLUGS` so older consumers of `DI_MODE_SLUGS` keep seeing
only wiring modes; `DI_MODE_SLUGS_BY_MODE` maps all eight modes back to slugs.

### GNS NAS

```python
from grandstream_home_api import GNSNasAPI

api = GNSNasAPI(
    host="192.168.1.100",
    username="admin",
    password="password",
    port=5000,
)

if api.login():
    # Get system info
    info = api.get_system_info()

    # Reboot device
    api.reboot()
```

## Supported Devices

- **GDS372X/GDS373X/GSC356X Series**
- **GNS5004X Series**

## License

Apache License 2.0


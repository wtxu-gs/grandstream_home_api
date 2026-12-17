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
    DEVICE_CAPABILITIES,
    DEVICE_TYPE_FLAG_OVERRIDES,
)

features = dict(DEVICE_CAPABILITIES["GDS3725"])
features.update(DEVICE_TYPE_FLAG_OVERRIDES["GDS"])
```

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


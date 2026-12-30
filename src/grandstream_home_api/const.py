"""Constants for Grandstream Home API library."""

from typing import Final, Literal

# Version information
INTEGRATION_VERSION = "1.0.0"

# Default settings
DEFAULT_PORT = 443  # Default HTTPS port for GDS devices
DEFAULT_HTTP_PORT = 5000
DEFAULT_HTTPS_PORT = 5001
DEFAULT_USERNAME = "gdsha"
DEFAULT_USERNAME_GNS = "admin"
DEFAULT_RTSP_PORT = 554

# Device Types
DEVICE_TYPE_GDS: Final[Literal["GDS"]] = "GDS"
DEVICE_TYPE_GNS_NAS: Final[Literal["GNS"]] = "GNS"
DEVICE_TYPE_GSC: Final[Literal["GSC"]] = "GSC"  # GSC devices use GDS API internally
DEVICE_TYPE_GWN_SWITCH: Final[Literal["GWN_SWITCH"]] = "GWN_SWITCH"
DEVICE_TYPE_GWN_ROUTER: Final[Literal["GWN_ROUTER"]] = "GWN_ROUTER"
DEVICE_TYPE_GWN_AP: Final[Literal["GWN_AP"]] = "GWN_AP"

# Door unlock API constants
ACCESS_TOKEN_TTL = 3300  # 55 minutes in seconds

# Door unlock API error codes
UNLOCK_CODE_SUCCESS = "0"
UNLOCK_CODE_AUTH_FAILED = "-100"
UNLOCK_CODE_MATERIAL_EMPTY = "-200"
UNLOCK_CODE_TIMESTAMP_EXPIRED = "-300"
UNLOCK_CODE_PERMISSION_DENIED = "-400"
UNLOCK_CODE_CHALLENGE_INVALID = "-500"

# Door action types
DOOR_ACTION_UNLOCK = "1"
DOOR_ACTION_LOCK = "2"

# API Content Types
CONTENT_TYPE_JSON = "application/json"
CONTENT_TYPE_FORM = "application/x-www-form-urlencoded"
ACCEPT_JSON = "application/json, text/plain, */*"

# API Header Names
HEADER_AUTHORIZATION = "Authorization"
HEADER_CONTENT_TYPE = "Content-Type"

# HTTP Methods
HTTP_METHOD_GET = "GET"
HTTP_METHOD_POST = "POST"

# API Timeout Settings (seconds)
GDS_TIMEOUT_CONNECT = 5
GDS_TIMEOUT_READ = 30
GDS_TIMEOUT_SOCKET_CHECK = 2
GNS_DEFAULT_TIMEOUT = 20

# Webhook notification categories reported by GDS/GSC devices
EVENT_TYPE_ALERT: Final[Literal["alert"]] = "alert"
EVENT_TYPE_ACCESS: Final[Literal["access"]] = "access"
EVENT_TYPE_BIZ: Final[Literal["biz"]] = "biz"

# Business event types reported inside a "biz" notification
BIZ_TYPE_DOORBELL: Final[str] = "1"
BIZ_TYPE_ADMIN_KEY: Final[str] = "2"
BIZ_TYPE_QUICK_KEY: Final[str] = "3"
BIZ_TYPE_DI_STATE: Final[str] = "4"

# Field names used by the firmware in biz notifications
FIELD_BIZ_TYPE: Final[str] = "bizType"
FIELD_DETAIL_MAP: Final[str] = "detailMap"
FIELD_QUICK_KEY_ID: Final[str] = "quickKeyId"
FIELD_DI_INPUT_ID: Final[str] = "diInputId"
FIELD_DI_MODE: Final[str] = "diMode"
FIELD_DI_EVENT_STATE: Final[str] = "diEventState"
FIELD_DI_TRIGGER_MODE: Final[str] = "diTriggerMode"

# Field names used by the firmware in access and alert notifications
FIELD_ACCESS_TYPE: Final[str] = "accessType"
FIELD_ALERT_TYPE: Final[str] = "alertType"

# Digital input channels and dedicated quick keys reported by devices
DI_INPUT_IDS: Final[tuple[int, ...]] = (1, 2, 3)
QUICK_KEY_IDS: Final[tuple[int, ...]] = (1, 2, 3, 4)

# Digital input modes and their active level semantics
DI_MODE_ALARM: Final[int] = 1
DI_MODE_OPEN_SIGNAL: Final[int] = 2
DI_MODE_DOOR_STATE: Final[int] = 4
DI_MODE_DOORBELL_CALL: Final[int] = 5
DI_MODE_QUICK_KEY1_CALL: Final[int] = 6
DI_MODE_QUICK_KEY2_CALL: Final[int] = 7
DI_MODE_QUICK_KEY3_CALL: Final[int] = 8
DI_MODE_QUICK_KEY4_CALL: Final[int] = 9
DI_ACTIVE_LEVEL: Final[dict[int, int]] = {
    DI_MODE_ALARM: 1,
    DI_MODE_OPEN_SIGNAL: 1,
    DI_MODE_DOOR_STATE: 0,
    DI_MODE_DOORBELL_CALL: 1,
    DI_MODE_QUICK_KEY1_CALL: 1,
    DI_MODE_QUICK_KEY2_CALL: 1,
    DI_MODE_QUICK_KEY3_CALL: 1,
    DI_MODE_QUICK_KEY4_CALL: 1,
}
DI_TRIGGER_MODE_NORMALLY_OPEN: Final[int] = 0
DI_TRIGGER_MODE_NORMALLY_CLOSED: Final[int] = 1

# Semantic names of the digital input wiring modes. Kept to wiring modes only
# so older consumers iterating it never pick up simulated quick key calls.
DI_MODE_SLUGS: Final[dict[str, int]] = {
    "alarm": DI_MODE_ALARM,
    "open_signal": DI_MODE_OPEN_SIGNAL,
    "door_sensor": DI_MODE_DOOR_STATE,
    "doorbell": DI_MODE_DOORBELL_CALL,
}
DI_QUICK_KEY_MODE_SLUGS: Final[dict[str, int]] = {
    "quick_key_1": DI_MODE_QUICK_KEY1_CALL,
    "quick_key_2": DI_MODE_QUICK_KEY2_CALL,
    "quick_key_3": DI_MODE_QUICK_KEY3_CALL,
    "quick_key_4": DI_MODE_QUICK_KEY4_CALL,
}

# Reverse lookup of all DI modes (wiring and quick key call) keyed by diMode
DI_MODE_SLUGS_BY_MODE: Final[dict[int, str]] = {
    mode: slug for slug, mode in {**DI_MODE_SLUGS, **DI_QUICK_KEY_MODE_SLUGS}.items()
}

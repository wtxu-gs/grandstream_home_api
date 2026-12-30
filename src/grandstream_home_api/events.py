"""Parsing of GDS/GSC webhook notifications into structured event payloads.

These helpers turn a raw device notification into plain dictionaries that the
integration can dispatch as bus events. The alert and access slugs are used as
Home Assistant device trigger names, so they are part of the public contract of
this package.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
import logging
from typing import Any

from grandstream_home_api.const import (
    BIZ_TYPE_ADMIN_KEY,
    BIZ_TYPE_DI_STATE,
    BIZ_TYPE_DOORBELL,
    BIZ_TYPE_QUICK_KEY,
    DEVICE_TYPE_GDS,
    DEVICE_TYPE_GSC,
    DI_ACTIVE_LEVEL,
    DI_INPUT_IDS,
    DI_MODE_DOORBELL_CALL,
    DI_MODE_SLUGS,
    DI_MODE_SLUGS_BY_MODE,
    DI_QUICK_KEY_MODE_SLUGS,
    DI_TRIGGER_MODE_NORMALLY_OPEN,
    EVENT_TYPE_ACCESS,
    EVENT_TYPE_ALERT,
    EVENT_TYPE_BIZ,
    FIELD_ALERT_TYPE,
    FIELD_ACCESS_TYPE,
    FIELD_BIZ_TYPE,
    FIELD_DETAIL_MAP,
    FIELD_DI_EVENT_STATE,
    FIELD_DI_INPUT_ID,
    FIELD_DI_MODE,
    FIELD_DI_TRIGGER_MODE,
)

_LOGGER = logging.getLogger(__name__)

# Human readable descriptions for alert events, keyed by alertType
ALARM_DESCRIPTIONS: dict[str, str] = {
    "0": "Personnel stay/intrusion alarm",
    "1": "Hostage alarm",
    "2": "Tamper alarm",
    "3": "Keypad input error alarm",
    "4": "Non-scheduled access alarm",
    "5": "Non-authorized RFID card access alarm",
    "6": "Abnormal sound alarm",
    "7": "High temperature alarm",
    "8": "DI 1",
    "9": "DI 2",
    "10": "DI 3",
    "15": "SD card unavailable alarm",
    "16": "SD card formatted alarm",
    "17": "Remote unlock with wrong password alarm",
    "18": "Insufficient power alarm",
    "19": "Safe room alarm",
    "20": "Door open timeout alarm",
    "21": "Backend admin continuous authentication failure alarm",
}

# Human readable descriptions for access events, keyed by accessType
ACCESS_TYPE_DESCRIPTIONS: dict[str, str] = {
    "0": "RFID card access",
    "1": "SIP call access",
    "2": "Common password access",
    "3": "Personal password access",
    "4": "Card and password access",
    "5": "Temporary password access",
    "6": "Forced door opening",
    "7": "Remote unlock",
    "8": "HTTP access",
    "9": "QR code access",
    "10": "Bluetooth access",
    "11": "NFC access",
    "12": "PIN access",
    "13": "Guest QR code access",
    "14": "Touch pass access",
    "15": "Third party access",
    "16": "Indoor unit access",
    "17": "Indoor unit remote unlock",
    "18": "Password and face access",
    "19": "Card and face access",
    "20": "Face and password access",
    "21": "Face and card access",
    "22": "Face recognition access",
}

# Semantic names for the alert codes, keyed by alertType. The DI codes 8, 9 and
# 10 are reported through the digital input channel instead, so they have no
# name here.
ALERT_TYPE_SLUGS: dict[str, str] = {
    "0": "personnel_intrusion",
    "1": "hostage",
    "2": "tamper",
    "3": "keypad_error",
    "4": "non_scheduled_access",
    "5": "unauthorized_rfid",
    "6": "abnormal_sound",
    "7": "high_temperature",
    "15": "sd_card_unavailable",
    "16": "sd_card_formatted",
    "17": "remote_unlock_wrong_password",
    "18": "power_insufficient",
    "19": "safe_room_alarm",
    "20": "door_close_timeout",
    "21": "admin_auth_failure",
}

# Semantic names for the access codes, keyed by accessType
ACCESS_TYPE_SLUGS: dict[str, str] = {
    "0": "rfid",
    "1": "sip",
    "2": "common_password",
    "3": "personal_password",
    "4": "card_password",
    "5": "temp_password",
    "6": "forced",
    "7": "remote",
    "8": "http",
    "9": "qrcode",
    "10": "ble",
    "11": "nfc",
    "12": "pin",
    "13": "guest_qrcode",
    "14": "touch_pass",
    "15": "third_party",
    "16": "indoor_unit",
    "17": "indoor_unit_remote",
    "18": "password_face",
    "19": "card_face",
    "20": "face_password",
    "21": "face_card",
    "22": "face",
}

# Human readable descriptions for biz events, keyed by bizType
BIZ_DESCRIPTIONS: dict[str, str] = {
    BIZ_TYPE_DOORBELL: "Doorbell/Call key pressed",
    BIZ_TYPE_ADMIN_KEY: "Admin key pressed",
    BIZ_TYPE_QUICK_KEY: "Quick key pressed",
    BIZ_TYPE_DI_STATE: "Digital input state",
}

# Notification kinds reported by parse_notification; access and alert
# notifications are reported by firmware as two types but carry the same
# eventDetails shape, so they share one kind.
NOTIFICATION_BIZ = "biz"
NOTIFICATION_ALARM = "alarm"

# Product model -> capability flags; unknown models fall back to all True.
# The flags describe hardware, the trigger names they map to live in the
# integration so this library stays free of Home Assistant concepts.
DEVICE_CAPABILITIES: dict[str, dict[str, bool]] = {
    "GDS3722": {
        "has_doorbell_key": False,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": False,
        "has_qr_code_unlock": False,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": False,
        "has_security_mode": True,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": False,
        "has_indoor_unit": False,
        "has_indoor_unit_remote": True,
    },
    "GDS3725": {
        "has_doorbell_key": True,
        "has_admin_key": True,
        "has_quick_key": False,
        "has_di_3": True,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": True,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": True,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GDS3726": {
        "has_doorbell_key": True,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": True,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GDS3726Q": {
        "has_doorbell_key": False,
        "has_admin_key": False,
        "has_quick_key": True,
        "has_di_3": True,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GDS3727": {
        "has_doorbell_key": True,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": False,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GDS3730": {
        "has_doorbell_key": True,
        "has_admin_key": True,
        "has_quick_key": False,
        "has_di_3": True,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": True,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": True,
        "has_face_recognition": True,
        "has_admin_auth_failure_alarm": True,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GDS3732": {
        "has_doorbell_key": True,
        "has_admin_key": True,
        "has_quick_key": False,
        "has_di_3": True,
        "has_qr_code_unlock": True,
        "has_bluetooth": True,
        "has_nfc": True,
        "has_rfid": True,
        "has_duress_alarm": True,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": True,
        "has_password_unlock": True,
        "has_face_recognition": True,
        "has_admin_auth_failure_alarm": True,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GSC3560": {
        "has_doorbell_key": False,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": False,
        "has_qr_code_unlock": False,
        "has_bluetooth": True,
        "has_nfc": False,
        "has_rfid": False,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": False,
        "has_security_mode": False,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
    "GSC3565": {
        "has_doorbell_key": False,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": False,
        "has_qr_code_unlock": True,
        "has_bluetooth": False,
        "has_nfc": False,
        "has_rfid": False,
        "has_duress_alarm": False,
        "has_anti_tamper": True,
        "has_person_stay_alarm": True,
        "has_security_mode": False,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_abnormal_sound_alarm": False,
        "has_sd_card": True,
        "has_indoor_unit": True,
        "has_indoor_unit_remote": True,
    },
}

# Capability defaults for unknown models: everything is available except the
# dedicated quick keys, matching the GDS/GSC product line assumption.
DEFAULT_DEVICE_FEATURES: dict[str, bool] = {
    "has_di_3": True,
    "has_doorbell_key": True,
    "has_admin_key": True,
    "has_quick_key": False,
    "has_qr_code_unlock": True,
    "has_bluetooth": True,
    "has_nfc": True,
    "has_rfid": True,
    "has_duress_alarm": True,
    "has_anti_tamper": True,
    "has_person_stay_alarm": True,
    "has_security_mode": True,
    "has_password_unlock": True,
    "has_face_recognition": True,
    "has_admin_auth_failure_alarm": True,
    # No device firmware reports abnormal sound alarms yet, enable per model once supported
    "has_abnormal_sound_alarm": False,
    "has_sd_card": True,
    # Only the GDS3722 lacks a local indoor unit interface
    "has_indoor_unit": True,
    "has_indoor_unit_remote": True,
}

# Capability flags forced by the device type, regardless of the product model.
# The overrides apply on top of the model table, so they also cover models
# that are not listed yet.
DEVICE_TYPE_FLAG_OVERRIDES: dict[str, dict[str, bool]] = {
    DEVICE_TYPE_GDS: {
        "has_call_key": False,
        "has_power_alarm": False,
    },
    DEVICE_TYPE_GSC: {
        "has_doorbell_key": False,
        "has_admin_key": False,
        "has_quick_key": False,
        "has_di_3": False,
        "has_nfc": False,
        "has_rfid": False,
        "has_duress_alarm": False,
        "has_security_mode": False,
        "has_password_unlock": False,
        "has_face_recognition": False,
        "has_admin_auth_failure_alarm": False,
        "has_call_key": True,
        "has_power_alarm": True,
    },
}

# Product model -> hardware layout: how many doors and digital inputs a device
# has, and whether it offers an RTSP stream, touch pass, a power supply alert or
# SIP calling. These values size entities instead of gating an event type.
DEVICE_UI_FEATURES: dict[str, dict[str, Any]] = {
    "GDS3722": {
        "door_count": 1,
        "has_rtsp": False,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": False,
    },
    "GDS3725": {
        "door_count": 2,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GDS3726": {
        "door_count": 2,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GDS3726Q": {
        "door_count": 2,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GDS3727": {
        "door_count": 1,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GDS3730": {
        "door_count": 2,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GDS3732": {
        "door_count": 2,
        "has_rtsp": True,
        "has_touch_pass": False,
        "has_power_alert": False,
        "has_sip_call": True,
    },
    "GSC3560": {
        "door_count": 2,
        "has_rtsp": False,
        "has_touch_pass": False,
        "has_power_alert": True,
        "has_sip_call": True,
    },
    "GSC3565": {
        "door_count": 2,
        "has_rtsp": False,
        "has_touch_pass": False,
        "has_power_alert": True,
        "has_sip_call": True,
    },
}

DEFAULT_DEVICE_UI_FEATURES: dict[str, Any] = {
    "door_count": 2,
    "has_rtsp": True,
    "has_touch_pass": False,
    "has_power_alert": True,
    "has_sip_call": True,
}


def resolve_device_features(
    device_type: str, product_model: str | None
) -> dict[str, Any]:
    """Return the capability flags and the hardware layout of a device.

    A model that is not listed assumes every capability, because hiding what the
    device does report is worse than offering what it never reports.
    """
    features: dict[str, Any] = dict(
        DEVICE_CAPABILITIES.get(product_model or "", DEFAULT_DEVICE_FEATURES)
    )
    features.update(DEVICE_TYPE_FLAG_OVERRIDES.get(device_type, {}))
    features.update(
        DEVICE_UI_FEATURES.get(product_model or "", DEFAULT_DEVICE_UI_FEATURES)
    )
    return features


_EVENT_CAPABILITY_FLAGS: tuple[str, ...] = (
    "has_di_3",
    "has_doorbell_key",
    "has_admin_key",
    "has_call_key",
    "has_quick_key",
    "has_qr_code_unlock",
    "has_bluetooth",
    "has_nfc",
    "has_rfid",
    "has_duress_alarm",
    "has_anti_tamper",
    "has_person_stay_alarm",
    "has_security_mode",
    "has_password_unlock",
    "has_face_recognition",
    "has_admin_auth_failure_alarm",
    "has_abnormal_sound_alarm",
    "has_sd_card",
    "has_indoor_unit",
    "has_indoor_unit_remote",
    "has_power_alarm",
    "has_sip_call",
    "has_touch_pass",
)

# Capability flags for unknown models: every event gate is open, unlike
# DEFAULT_DEVICE_FEATURES which keeps dedicated quick keys off by default.
DEFAULT_EVENT_CAPABILITIES: dict[str, bool] = dict.fromkeys(
    _EVENT_CAPABILITY_FLAGS, True
)


def resolve_event_capabilities(
    device_type: str, product_model: str | None
) -> dict[str, bool]:
    """Return the boolean capability flags that gate device events.

    An unlisted model assumes every capability so a reported event is never
    hidden. Only boolean event gates are returned, not UI layout values.
    """
    features: dict[str, bool] = dict(
        DEVICE_CAPABILITIES.get(product_model or "", DEFAULT_EVENT_CAPABILITIES)
    )
    features.update(DEVICE_TYPE_FLAG_OVERRIDES.get(device_type, {}))
    ui_features = DEVICE_UI_FEATURES.get(product_model or "", {})
    if (sip := ui_features.get("has_sip_call")) is not None:
        features["has_sip_call"] = bool(sip)
    if (touch := ui_features.get("has_touch_pass")) is not None:
        features["has_touch_pass"] = bool(touch)
    return features


def resolve_di_mode_slugs(features: Mapping[str, Any]) -> list[str]:
    """Return the digital input mode slugs supported by the resolved features.

    A doorbell call needs a doorbell key and SIP calling to place the call, and
    a simulated quick key call needs quick keys; other modes have no key gate.
    """
    modes: list[str] = []
    for slug in DI_MODE_SLUGS:
        if slug == "doorbell" and not (
            features.get("has_doorbell_key", True)
            and features.get("has_sip_call", True)
        ):
            continue
        modes.append(slug)
    if features.get("has_quick_key", False):
        modes.extend(DI_QUICK_KEY_MODE_SLUGS)
    return modes


def supported_di_ports(features: Mapping[str, Any]) -> list[int]:
    """Return the digital input port numbers available on the device."""
    return [
        port for port in DI_INPUT_IDS if port != 3 or features.get("has_di_3", False)
    ]


def as_int(value: Any) -> int | None:
    """Parse an int from a field that may arrive as a string."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _event_time(event_time_ms: Any) -> tuple[int, str]:
    """Return (epoch milliseconds, ISO string) from a reported timestamp."""
    timestamp = as_int(event_time_ms)
    if timestamp is None:
        timestamp = int(datetime.now(UTC).timestamp() * 1000)
    return timestamp, datetime.fromtimestamp(timestamp / 1000, tz=UTC).isoformat()


def parse_di_level(fields: dict[str, Any]) -> int | None:
    """Return the logical level (0/1) reported by a digital input.

    Devices already report the wired logical state in diEventState, so it is
    used directly without any normally-closed inversion. Returns None when
    diEventState is unusable.
    """
    return as_int(fields.get(FIELD_DI_EVENT_STATE))


def is_di_level_active(mode: int, level: int) -> bool | None:
    """Return whether a level activates the DI mode, or None for an unknown mode."""
    active_level = DI_ACTIVE_LEVEL.get(mode)
    if active_level is None:
        return None
    return level == active_level


def parse_di_event(data: Mapping[str, Any]) -> tuple[int, str, bool] | None:
    """Parse a digital input biz payload into (port, mode slug, active).

    Returns None when the payload is not a digital input event or a field
    needed to interpret it is missing or unusable.
    """
    if str(data.get(FIELD_BIZ_TYPE)) != BIZ_TYPE_DI_STATE:
        return None

    mode = as_int(data.get(FIELD_DI_MODE))
    port = as_int(data.get(FIELD_DI_INPUT_ID))
    level = as_int(data.get(FIELD_DI_EVENT_STATE))
    if mode is None or port is None or level is None:
        return None

    mode_slug = DI_MODE_SLUGS_BY_MODE.get(mode)
    active = is_di_level_active(mode, level)
    if mode_slug is None or active is None:
        return None

    return port, mode_slug, active


def parse_di_report(fields: Mapping[str, Any]) -> tuple[int, int] | None:
    """Parse a digital input report into (trigger mode, logical level).

    The wiring mode is returned next to the level so callers can report how the
    port is wired; the level itself is the logical state, because devices
    already invert a normally closed port before reporting diEventState.
    Returns None when diEventState is unusable.
    """
    level = as_int(fields.get(FIELD_DI_EVENT_STATE))
    if level is None:
        return None

    trigger_mode = as_int(fields.get(FIELD_DI_TRIGGER_MODE))
    if trigger_mode is None:
        # An unparsable wiring setting must not mask the reported level
        trigger_mode = DI_TRIGGER_MODE_NORMALLY_OPEN
    return trigger_mode, level


def parse_alarm_event(data: dict[str, Any]) -> dict[str, Any] | None:
    """Parse an access or alert notification into an event payload.

    Returns None when the payload lacks usable event details.
    """
    event_type = data.get("type")
    event_details = data.get("eventDetails")
    if not isinstance(event_details, list) or not event_details:
        _LOGGER.warning("Missing 'eventDetails' in event data: %s", data)
        return None

    detail = event_details[0]
    if not isinstance(detail, dict):
        _LOGGER.warning("Ignoring non-dict event detail: %s", detail)
        return None

    nested = detail.get("data")
    payload: dict[str, Any] = nested if isinstance(nested, dict) else {}
    timestamp, iso_time = _event_time(detail.get("eventTime"))

    event_data: dict[str, Any] = {
        "type": event_type,
        "mac": data.get("mac"),
        "timestamp": timestamp,
        "datetime": iso_time,
        "info": detail.get("eventMessage", ""),
        "event_id": detail.get("eventId"),
    }

    if event_type == EVENT_TYPE_ACCESS:
        access_type = payload.get(FIELD_ACCESS_TYPE)
        event_data[FIELD_ACCESS_TYPE] = (
            str(access_type) if access_type is not None else None
        )
        event_data["accessUserId"] = payload.get("accessUserId")
        event_data["accessUserName"] = payload.get("accessUserName")
        event_data["relay"] = payload.get("relay")
        event_data["event_description"] = ACCESS_TYPE_DESCRIPTIONS.get(
            event_data[FIELD_ACCESS_TYPE] or "", "Unknown access"
        )
    elif event_type == EVENT_TYPE_ALERT:
        alert_type = payload.get(FIELD_ALERT_TYPE)
        if alert_type is None:
            alert_type = detail.get("eventCode")
        event_data[FIELD_ALERT_TYPE] = str(alert_type) if alert_type is not None else ""
        event_data["event_description"] = ALARM_DESCRIPTIONS.get(
            event_data[FIELD_ALERT_TYPE], "Unknown alarm"
        )
    else:
        _LOGGER.warning("Unknown event type: %s", event_type)

    return event_data


def parse_biz_events(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse a biz notification into one event payload per reported item.

    A digital input configured as a doorbell call additionally reports a plain
    doorbell press so doorbell automations fire regardless of the wiring.
    """
    event_details = data.get("eventDetails")
    if isinstance(event_details, list) and event_details:
        items = [item for item in event_details if isinstance(item, dict)]
    else:
        items = [data]

    events: list[dict[str, Any]] = []
    for item in items:
        # Wrapped payloads nest bizType/detailMap under data, flat ones keep them at top level
        nested = item.get("data")
        payload: dict[str, Any] = nested if isinstance(nested, dict) else item

        biz_type = payload.get(FIELD_BIZ_TYPE)
        if biz_type is None:
            _LOGGER.warning("Missing 'bizType' in biz event data: %s", item)
            continue

        biz_type = str(biz_type)
        detail_map = payload.get(FIELD_DETAIL_MAP)
        if not isinstance(detail_map, dict):
            detail_map = {}

        timestamp, iso_time = _event_time(item.get("eventTime"))
        event_data: dict[str, Any] = {
            "type": EVENT_TYPE_BIZ,
            FIELD_BIZ_TYPE: biz_type,
            "description": BIZ_DESCRIPTIONS.get(biz_type, "Unknown biz event"),
            "timestamp": timestamp,
            "datetime": iso_time,
            "event_id": item.get("eventId"),
            "mac": data.get("mac"),
            FIELD_DETAIL_MAP: detail_map,
        }
        # The detail map is exposed as flat fields but must not shadow them
        event_data.update(
            {key: value for key, value in detail_map.items() if key not in event_data}
        )
        events.append(event_data)

        if (
            biz_type == BIZ_TYPE_DI_STATE
            and parse_di_level(detail_map) == 1
            and as_int(detail_map.get(FIELD_DI_MODE)) == DI_MODE_DOORBELL_CALL
        ):
            events.append(
                {
                    **event_data,
                    FIELD_BIZ_TYPE: BIZ_TYPE_DOORBELL,
                    "description": BIZ_DESCRIPTIONS[BIZ_TYPE_DOORBELL],
                }
            )

    return events


def parse_notification(
    data: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    """Split a raw device notification into (kind, event payload) pairs.

    Biz notifications report bizType at the top level, wrapped in eventDetails,
    or both; access and alert notifications are dispatched as one alarm event.
    Payloads without a usable event yield an empty list.
    """
    event_type = data.get("type")

    if event_type == EVENT_TYPE_BIZ or FIELD_BIZ_TYPE in data:
        return [(NOTIFICATION_BIZ, event) for event in parse_biz_events(data)]

    if event_type in (EVENT_TYPE_ACCESS, EVENT_TYPE_ALERT):
        alarm_event = parse_alarm_event(data)
        if alarm_event is None:
            return []
        return [(NOTIFICATION_ALARM, alarm_event)]

    return []

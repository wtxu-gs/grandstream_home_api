"""Tests for the notification parsing helpers."""

from grandstream_home_api import (
    ACCESS_TYPE_DESCRIPTIONS,
    ACCESS_TYPE_SLUGS,
    ALARM_DESCRIPTIONS,
    ALERT_TYPE_SLUGS,
    BIZ_DESCRIPTIONS,
    BIZ_TYPE_ADMIN_KEY,
    BIZ_TYPE_DI_STATE,
    BIZ_TYPE_DOORBELL,
    BIZ_TYPE_QUICK_KEY,
    DEFAULT_DEVICE_FEATURES,
    DEVICE_CAPABILITIES,
    DEVICE_TYPE_FLAG_OVERRIDES,
    DI_ACTIVE_LEVEL,
    DI_MODE_DOORBELL_CALL,
    DI_MODE_SLUGS,
    DI_TRIGGER_MODE_NORMALLY_CLOSED,
    DI_TRIGGER_MODE_NORMALLY_OPEN,
    NOTIFICATION_ALARM,
    NOTIFICATION_BIZ,
    as_int,
    parse_di_report,
    parse_notification,
    resolve_device_features,
)


def test_every_di_mode_has_an_active_level() -> None:
    """Every exposed DI mode defines the level that counts as active."""
    assert set(DI_MODE_SLUGS.values()) <= set(DI_ACTIVE_LEVEL)


def test_as_int_accepts_string_numbers() -> None:
    """Devices report numeric fields as strings."""
    assert as_int("7") == 7
    assert as_int(None) is None
    assert as_int("bogus") is None


def test_parse_notification_alert() -> None:
    """An alert notification is parsed into one alarm event."""
    events = parse_notification(
        {
            "type": "alert",
            "mac": "EC74D79753C5",
            "eventDetails": [
                {"eventId": "1", "eventTime": "1700000000000", "data": {"alertType": 2}}
            ],
        }
    )

    assert [(kind, event["alertType"]) for kind, event in events] == [
        (NOTIFICATION_ALARM, "2")
    ]
    assert events[0][1]["event_description"] == "Tamper alarm"


def test_parse_notification_access() -> None:
    """An access notification shares the alarm kind with alerts."""
    events = parse_notification(
        {
            "type": "access",
            "eventDetails": [
                {
                    "eventId": "2",
                    "eventTime": "1700000000000",
                    "data": {"accessType": 7, "accessUserName": "John"},
                }
            ],
        }
    )

    assert len(events) == 1
    kind, event = events[0]
    assert kind == NOTIFICATION_ALARM
    assert event["accessType"] == "7"
    assert event["accessUserName"] == "John"


def test_parse_notification_wrapped_biz() -> None:
    """A biz notification nests its fields inside eventDetails."""
    events = parse_notification(
        {
            "type": "biz",
            "mac": "EC74D79753C5",
            "eventDetails": [
                {"eventId": "3", "eventTime": "1700000000000", "data": {"bizType": 1}}
            ],
        }
    )

    assert len(events) == 1
    kind, event = events[0]
    assert kind == NOTIFICATION_BIZ
    assert event["bizType"] == BIZ_TYPE_DOORBELL


def test_parse_notification_flat_biz_without_type() -> None:
    """Some firmware reports bizType at the top level with no type field."""
    events = parse_notification({"bizType": "1", "detailMap": {}})

    assert len(events) == 1
    kind, event = events[0]
    assert kind == NOTIFICATION_BIZ
    assert event["bizType"] == BIZ_TYPE_DOORBELL


def test_parse_notification_doorbell_wired_di() -> None:
    """A doorbell call DI also reports a plain doorbell press."""
    events = parse_notification(
        {
            "type": "biz",
            "eventDetails": [
                {
                    "eventId": "4",
                    "eventTime": "1700000000000",
                    "data": {
                        "bizType": BIZ_TYPE_DI_STATE,
                        "detailMap": {
                            "diInputId": "1",
                            "diMode": str(DI_MODE_DOORBELL_CALL),
                            "diEventState": "1",
                        },
                    },
                }
            ],
        }
    )

    assert [event["bizType"] for _, event in events] == [
        BIZ_TYPE_DI_STATE,
        BIZ_TYPE_DOORBELL,
    ]


def test_parse_notification_ignores_unusable_payloads() -> None:
    """Payloads without a known notification shape yield nothing."""
    assert parse_notification({}) == []
    assert parse_notification({"type": "unknown"}) == []
    assert parse_notification({"type": "alert", "eventDetails": []}) == []


def test_alert_type_slugs_have_descriptions() -> None:
    """Every named alert code has a description."""
    assert set(ALERT_TYPE_SLUGS) <= set(ALARM_DESCRIPTIONS)


def test_access_type_slugs_have_descriptions() -> None:
    """Every named access code has a description."""
    assert set(ACCESS_TYPE_SLUGS) <= set(ACCESS_TYPE_DESCRIPTIONS)


def test_type_flag_overrides_match_the_model_table() -> None:
    """Model tables agree with the type wide capability overrides."""
    for device_type, overrides in DEVICE_TYPE_FLAG_OVERRIDES.items():
        for model, features in DEVICE_CAPABILITIES.items():
            if not model.startswith(device_type):
                continue
            for flag, value in overrides.items():
                if flag in features:
                    assert features[flag] is value


def test_type_only_flags_are_not_listed_per_model() -> None:
    """Flags only a device type provides are not listed in the model tables."""
    for device_type, overrides in DEVICE_TYPE_FLAG_OVERRIDES.items():
        for model, features in DEVICE_CAPABILITIES.items():
            if not model.startswith(device_type):
                continue
            for flag, value in overrides.items():
                if value:
                    assert flag not in features


def test_alarm_descriptions_cover_device_alarm_codes() -> None:
    """Every alarm code the devices report has a description."""
    for code in ("15", "16", "17", "18", "19", "20", "21"):
        assert ALARM_DESCRIPTIONS[code]


def test_parse_notification_alert_describes_device_alarm_codes() -> None:
    """An alarm reported with a device specific code is described."""
    events = parse_notification(
        {
            "type": "alert",
            "eventDetails": [
                {
                    "eventId": "5",
                    "eventTime": "1700000000000",
                    "data": {"alertType": 18},
                }
            ],
        }
    )

    assert events[0][1]["event_description"] == "Insufficient power alarm"


def test_parse_notification_access_has_description() -> None:
    """An access notification reports a human readable description."""
    events = parse_notification(
        {
            "type": "access",
            "eventDetails": [
                {
                    "eventId": "6",
                    "eventTime": "1700000000000",
                    "data": {"accessType": 0},
                }
            ],
        }
    )

    assert events[0][1]["event_description"] == "RFID card access"


def test_biz_descriptions_cover_admin_and_quick_key() -> None:
    """Admin key and quick key notifications are described."""
    assert BIZ_DESCRIPTIONS[BIZ_TYPE_ADMIN_KEY]
    assert BIZ_DESCRIPTIONS[BIZ_TYPE_QUICK_KEY]


def test_parse_notification_admin_key() -> None:
    """An admin key press is reported as a biz notification."""
    events = parse_notification(
        {
            "type": "biz",
            "eventDetails": [
                {
                    "eventId": "7",
                    "eventTime": "1700000000000",
                    "data": {"bizType": BIZ_TYPE_ADMIN_KEY},
                }
            ],
        }
    )

    assert len(events) == 1
    kind, event = events[0]
    assert kind == NOTIFICATION_BIZ
    assert event["bizType"] == BIZ_TYPE_ADMIN_KEY
    assert event["description"] == BIZ_DESCRIPTIONS[BIZ_TYPE_ADMIN_KEY]


def test_parse_di_report_reports_the_wiring_mode() -> None:
    """The wiring mode comes back next to the level, string numbers included."""
    assert parse_di_report({"diEventState": "1", "diTriggerMode": "1"}) == (
        DI_TRIGGER_MODE_NORMALLY_CLOSED,
        1,
    )
    assert parse_di_report({"diEventState": 0}) == (DI_TRIGGER_MODE_NORMALLY_OPEN, 0)
    assert parse_di_report({"diEventState": "x", "diTriggerMode": "2"}) is None


def test_gds3722_has_a_single_door_and_no_dedicated_keys() -> None:
    """A GDS3722 drives one door, two digital inputs and no SIP calling."""
    features = resolve_device_features("GDS", "GDS3722")

    assert features["door_count"] == 1
    assert features["has_sip_call"] is False
    assert features["has_di_3"] is False
    assert features["has_doorbell_key"] is False
    assert features["has_admin_key"] is False
    assert features["has_indoor_unit"] is False
    assert features["has_indoor_unit_remote"] is True


def test_only_the_gds3722_lacks_the_local_indoor_unit() -> None:
    """Every other model reports door opens from a local and a remote indoor unit."""
    without_local = {
        model for model, flags in DEVICE_CAPABILITIES.items() if not flags["has_indoor_unit"]
    }
    assert without_local == {"GDS3722"}
    assert all(flags["has_indoor_unit_remote"] for flags in DEVICE_CAPABILITIES.values())
    assert DEFAULT_DEVICE_FEATURES["has_indoor_unit"] is True
    assert DEFAULT_DEVICE_FEATURES["has_indoor_unit_remote"] is True


def test_resolve_device_features_falls_back_to_the_line_defaults() -> None:
    """An unlisted model keeps every capability so no event gets hidden."""
    features = resolve_device_features("GDS", "GDS3799")

    assert features["has_doorbell_key"] is True
    assert features["has_di_3"] is True
    assert features["has_sip_call"] is True
    assert features["door_count"] == 2


def test_resolve_device_features_applies_the_device_type_overrides() -> None:
    """The device type overrides win over the model table."""
    features = resolve_device_features("GSC", "GSC3560")

    assert features["has_doorbell_key"] is False
    assert features["has_call_key"] is True
    assert features["has_power_alarm"] is True

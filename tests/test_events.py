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
    DEVICE_CAPABILITIES,
    DEVICE_TYPE_FLAG_OVERRIDES,
    DI_ACTIVE_LEVEL,
    DI_MODE_DOORBELL_CALL,
    DI_MODE_SLUGS,
    NOTIFICATION_ALARM,
    NOTIFICATION_BIZ,
    as_int,
    parse_notification,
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

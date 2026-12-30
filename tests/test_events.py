"""Tests for the notification parsing helpers."""

import pytest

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
    DI_MODE_QUICK_KEY1_CALL,
    DI_MODE_SLUGS,
    DI_MODE_SLUGS_BY_MODE,
    DI_QUICK_KEY_MODE_SLUGS,
    DI_TRIGGER_MODE_NORMALLY_CLOSED,
    DI_TRIGGER_MODE_NORMALLY_OPEN,
    NOTIFICATION_ALARM,
    NOTIFICATION_BIZ,
    as_int,
    is_di_level_active,
    parse_di_event,
    parse_di_report,
    parse_notification,
    resolve_device_features,
    resolve_di_mode_slugs,
    resolve_event_capabilities,
    supported_di_ports,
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
        model
        for model, flags in DEVICE_CAPABILITIES.items()
        if not flags["has_indoor_unit"]
    }
    assert without_local == {"GDS3722"}
    assert all(
        flags["has_indoor_unit_remote"] for flags in DEVICE_CAPABILITIES.values()
    )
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


def test_quick_key_call_modes_and_reverse_map() -> None:
    """Quick key calls stay out of DI_MODE_SLUGS and map to active level 1."""
    assert list(DI_MODE_SLUGS) == ["alarm", "open_signal", "door_sensor", "doorbell"]
    assert DI_QUICK_KEY_MODE_SLUGS == {
        "quick_key_1": 6,
        "quick_key_2": 7,
        "quick_key_3": 8,
        "quick_key_4": 9,
    }
    assert DI_QUICK_KEY_MODE_SLUGS["quick_key_1"] == DI_MODE_QUICK_KEY1_CALL
    assert all(DI_ACTIVE_LEVEL[mode] == 1 for mode in range(6, 10))
    all_slugs = {**DI_MODE_SLUGS, **DI_QUICK_KEY_MODE_SLUGS}
    assert all(DI_MODE_SLUGS_BY_MODE[mode] == slug for slug, mode in all_slugs.items())


@pytest.mark.parametrize(
    ("device_type", "product_model", "expected_modes", "expected_ports"),
    [
        pytest.param(
            "GDS",
            "GDS3726Q",
            [
                "alarm",
                "open_signal",
                "door_sensor",
                "quick_key_1",
                "quick_key_2",
                "quick_key_3",
                "quick_key_4",
            ],
            [1, 2, 3],
            id="quick-key-without-doorbell",
        ),
        pytest.param(
            "GDS",
            "GDS3725",
            ["alarm", "open_signal", "door_sensor", "doorbell"],
            [1, 2, 3],
            id="doorbell-without-quick-key",
        ),
        pytest.param(
            "GDS",
            "GDS3722",
            ["alarm", "open_signal", "door_sensor"],
            [1, 2],
            id="gds3722-two-ports-no-doorbell-no-quick-key",
        ),
        pytest.param(
            "GSC",
            "GSC3560",
            ["alarm", "open_signal", "door_sensor"],
            [1, 2],
            id="gsc3560-overrides-hide-doorbell-quick-key-and-di3",
        ),
        pytest.param(
            "GDS",
            "GDS3799",
            [
                "alarm",
                "open_signal",
                "door_sensor",
                "doorbell",
                "quick_key_1",
                "quick_key_2",
                "quick_key_3",
                "quick_key_4",
            ],
            [1, 2, 3],
            id="unknown-model-assumes-everything",
        ),
    ],
)
def test_di_modes_and_ports_follow_the_features(
    device_type: str,
    product_model: str,
    expected_modes: list[str],
    expected_ports: list[int],
) -> None:
    """DI modes and ports follow doorbell key, SIP, quick key and DI 3 flags."""
    features = resolve_event_capabilities(device_type, product_model)
    assert resolve_di_mode_slugs(features) == expected_modes
    assert supported_di_ports(features) == expected_ports
    assert all(isinstance(value, bool) for value in features.values())
    assert "door_count" not in features


def test_doorbell_di_requires_sip_call_even_with_a_doorbell_key() -> None:
    """A doorbell key alone is not enough when the model cannot make SIP calls."""
    assert resolve_di_mode_slugs(
        {"has_doorbell_key": True, "has_sip_call": False, "has_quick_key": False}
    ) == ["alarm", "open_signal", "door_sensor"]


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        (
            {"bizType": "4", "diInputId": "2", "diMode": 6, "diEventState": 1},
            (2, "quick_key_1", True),
        ),
        (
            {"bizType": 4, "diInputId": 3, "diMode": "9", "diEventState": 0},
            (3, "quick_key_4", False),
        ),
        (
            {"bizType": "4", "diInputId": 1, "diMode": 4, "diEventState": 0},
            (1, "door_sensor", True),
        ),
        ({"bizType": "3", "diInputId": 1, "diMode": 1, "diEventState": 1}, None),
        ({"bizType": "4", "diMode": 1, "diEventState": 1}, None),
        ({"bizType": "4", "diInputId": 1, "diEventState": 1}, None),
        ({"bizType": "4", "diInputId": 1, "diMode": 99, "diEventState": 1}, None),
        ({"bizType": "4", "diInputId": 1, "diMode": 1}, None),
    ],
)
def test_parse_di_event(
    fields: dict[str, object], expected: tuple[int, str, bool] | None
) -> None:
    """A DI biz payload parses into port, mode slug and active flag."""
    assert parse_di_event(fields) == expected


def test_is_di_level_active() -> None:
    """Active levels follow DI_ACTIVE_LEVEL and reject unknown modes."""
    assert is_di_level_active(4, 0) is True
    assert is_di_level_active(4, 1) is False
    assert is_di_level_active(6, 1) is True
    assert is_di_level_active(99, 1) is None

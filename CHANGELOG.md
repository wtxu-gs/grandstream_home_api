# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.14] - 2026-12-30

### Added
- `DI_MODE_QUICK_KEY1_CALL` to `DI_MODE_QUICK_KEY4_CALL` (modes 6-9), `DI_QUICK_KEY_MODE_SLUGS` (kept separate from `DI_MODE_SLUGS` so existing consumers of `DI_MODE_SLUGS` are unaffected), their `DI_ACTIVE_LEVEL` entries and the combined reverse map `DI_MODE_SLUGS_BY_MODE`
- `resolve_event_capabilities(device_type, product_model)` returning the boolean event gate flags with all-True defaults for unlisted models
- `resolve_di_mode_slugs(features)` and `supported_di_ports(features)` resolving the DI modes and ports offered for resolved features
- `is_di_level_active(mode, level)` and `parse_di_event(data)` for DI active-level lookup and `(port, mode_slug, active)` payload parsing

## [0.1.13] - 2026-12-26

### Added
- `has_indoor_unit` and `has_indoor_unit_remote` capability flags in `DEVICE_CAPABILITIES` for every model and in `DEFAULT_DEVICE_FEATURES`, gating the door access types reported by a local and by a remote indoor unit

### Changed
- The GDS3722 reports `has_indoor_unit` False: its firmware has no local indoor unit interface, while a remote indoor unit still opens the door

## [0.1.12] - 2026-12-24

### Added
- `has_abnormal_sound_alarm` and `has_sd_card` capability flags in `DEVICE_CAPABILITIES` for every model and in `DEFAULT_DEVICE_FEATURES`
- `has_abnormal_sound_alarm` is False for all models and the default: no device firmware reports abnormal sound alarms yet, enable it per model once a revision supports it

### Changed
- The GDS3722 capability table now matches its hardware: no RTSP camera, and no duress, person stay or backend administrator authentication failure alarms
- Reworded the alarm code 20 label from "Door close timeout alarm" to "Door open timeout alarm", matching its remained-open-too-long meaning

## [0.1.11] - 2026-12-23

### Added
- `resolve_device_features()` merging the capability flags, the device type overrides and the hardware layout into one dictionary
- `DEVICE_UI_FEATURES` and `DEFAULT_DEVICE_UI_FEATURES` with the door count, RTSP, touch pass, power alert and SIP calling support per model
- `parse_di_report()` returning the wiring mode next to the logical level of a digital input
- `DI_TRIGGER_MODE_NORMALLY_OPEN` and `FIELD_DI_TRIGGER_MODE` protocol constants
- The GDS3722 in `DEVICE_CAPABILITIES` and `DEVICE_UI_FEATURES`: one door relay, two digital inputs, no doorbell key, no admin key, no programmable quick keys, no SIP calling, and no password, QR code or face recognition unlocking

### Changed
- `has_touch_pass` is False for every model and in `DEFAULT_DEVICE_UI_FEATURES`; Touch Pass support is not confirmed on any firmware revision yet
- Bump version to 0.1.11

## [0.1.10] - 2026-12-17

### Added
- `parse_notification()` splitting a raw GDS/GSC webhook notification into `(kind, event)` pairs
- `parse_alarm_event()` and `parse_biz_events()` building the access, alert and business event payloads
- `parse_di_level()` reading the reported logical level of a digital input
- `ALERT_TYPE_SLUGS` and `ACCESS_TYPE_SLUGS` mapping the firmware codes to stable slugs
- `DEVICE_CAPABILITIES` with the hardware feature flags per product model
- `DEVICE_TYPE_FLAG_OVERRIDES` with the capability flags forced by the device type
- `DI_MODE_SLUGS`, `DI_ACTIVE_LEVEL`, `DI_INPUT_IDS`, `QUICK_KEY_IDS` and the `BIZ_TYPE_*` protocol constants

### Changed
- Bump version to 0.1.10

## [0.1.7] - 2026-08-06

### Added
- Support for gwn switch

## [0.1.4] - 2026-04-13

### Added

- `DEVICE_TYPE_GSC` constant for GSC device type detection
- `DEFAULT_USERNAME_GNS` constant for GNS default username
- 27 utility functions moved from Home Assistant integration:
  - `attempt_login()` - Attempt to login to device API with error handling
  - `build_sip_account_dict()` - Build SIP account dictionary from API response
  - `create_api_instance()` - Create API instance based on device type
  - `decrypt_password()` - Decrypt encrypted password
  - `detect_device_type()` - Detect device type from host
  - `determine_device_type_from_product()` - Determine device type from product name
  - `encrypt_password()` - Encrypt password for storage
  - `extract_mac_from_name()` - Extract MAC address from device name
  - `extract_port_from_txt()` - Extract port from TXT record properties
  - `fetch_gds_status()` - Fetch GDS device status and SIP accounts
  - `fetch_gns_metrics()` - Fetch GNS NAS device metrics
  - `fetch_sip_accounts()` - Fetch SIP account status
  - `generate_unique_id()` - Generate unique ID for config entry
  - `get_by_path()` - Get value from nested dict by path string
  - `get_default_port()` - Get default port for device type
  - `get_default_username()` - Get default username for device type
  - `get_device_info_from_txt()` - Extract device info from TXT records
  - `get_device_model_from_product()` - Get device model from product name
  - `is_encrypted_password()` - Check if password is encrypted
  - `is_grandstream_device()` - Check if device is a Grandstream device
  - `parse_mac_from_txt()` - Parse MAC address from TXT record value
  - `process_push_data()` - Process push notification data
  - `process_status()` - Process status data with length validation
  - `validate_ip_address()` - Validate IP address format
  - `validate_port()` - Validate port number
  - `SIP_STATUS_MAP` - Mapping for SIP registration status codes

### Fixed

- `is_grandstream_device()` - Added type check to handle non-string inputs (e.g., MagicMock objects in tests)
- `attempt_login()` - Added exception handling for `GrandstreamHAControlDisabledError` and `ValueError`

## [0.1.3] - 2026-04-08

### Changed
- Updated urllib3 dependency for Home Assistant compatibility

## [0.1.0] - 2026-04-08

### Added
- GDSPhoneAPI class for door phone device control
- GNSNasAPI class for NAS device control
- Authentication with challenge-response mechanism
- Device status monitoring
- Door unlock with code verification
- RTSP stream URL generation with IPv6 support
- System info and metrics retrieval
- Comprehensive error handling
- Type hints throughout the codebase

### Security
- Secure password hashing using PBKDF2
- Challenge-response authentication
- Token-based session management

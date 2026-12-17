package request

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"time"
)

// FieldType identifies the concrete representation of a typed event field.
type FieldType string

const (
	FieldString   FieldType = "string"
	FieldInt      FieldType = "int"
	FieldFloat    FieldType = "float"
	FieldBool     FieldType = "bool"
	FieldIP       FieldType = "ip"
	FieldDateTime FieldType = "datetime"
)

// TypedField stores a field's declared kind with its native Go value.
//
// Values must be string, int64, float64, bool, netip.Addr, or time.Time for
// their corresponding FieldType. JSON uses an explicit {type,value} object,
// so values such as an empty string, zero, and false remain present values.
type TypedField struct {
	Type  FieldType `json:"type"`
	Value any       `json:"value"`
}

// MarshalJSON validates the type/value pair before emitting its tagged value.
func (field TypedField) MarshalJSON() ([]byte, error) {
	if err := field.validate(); err != nil {
		return nil, err
	}
	type fieldJSON struct {
		Type  FieldType `json:"type"`
		Value any       `json:"value"`
	}
	return json.Marshal(fieldJSON{Type: field.Type, Value: field.Value})
}

// UnmarshalJSON decodes the JSON value into the concrete Go type selected by
// the explicit field tag. In particular, int remains int64 after a round trip.
func (field *TypedField) UnmarshalJSON(data []byte) error {
	if field == nil {
		return fmt.Errorf("decode typed field into nil receiver")
	}
	var encoded struct {
		Type  FieldType       `json:"type"`
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(data, &encoded); err != nil {
		return fmt.Errorf("decode typed field: %w", err)
	}
	if len(encoded.Value) == 0 || bytes.Equal(bytes.TrimSpace(encoded.Value), []byte("null")) {
		return fmt.Errorf("typed field %q requires a non-null value", encoded.Type)
	}
	var value any
	switch encoded.Type {
	case FieldString:
		var parsed string
		if err := json.Unmarshal(encoded.Value, &parsed); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	case FieldInt:
		var parsed int64
		if err := json.Unmarshal(encoded.Value, &parsed); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	case FieldFloat:
		var parsed float64
		if err := json.Unmarshal(encoded.Value, &parsed); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	case FieldBool:
		var parsed bool
		if err := json.Unmarshal(encoded.Value, &parsed); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	case FieldIP:
		var text string
		if err := json.Unmarshal(encoded.Value, &text); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		parsed, err := netip.ParseAddr(text)
		if err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	case FieldDateTime:
		var parsed time.Time
		if err := json.Unmarshal(encoded.Value, &parsed); err != nil {
			return invalidFieldValue(encoded.Type, err)
		}
		value = parsed
	default:
		return fmt.Errorf("unsupported typed field kind %q", encoded.Type)
	}
	decoded := TypedField{Type: encoded.Type, Value: value}
	if err := decoded.validate(); err != nil {
		return err
	}
	*field = decoded
	return nil
}

func invalidFieldValue(fieldType FieldType, err error) error {
	return fmt.Errorf("invalid %s field value: %w", fieldType, err)
}

func (field TypedField) validate() error {
	switch field.Type {
	case FieldString:
		if _, ok := field.Value.(string); !ok {
			return fmt.Errorf("field type %q requires a string value", field.Type)
		}
	case FieldInt:
		if _, ok := field.Value.(int64); !ok {
			return fmt.Errorf("field type %q requires an int64 value", field.Type)
		}
	case FieldFloat:
		value, ok := field.Value.(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) {
			return fmt.Errorf("field type %q requires a finite float64 value", field.Type)
		}
	case FieldBool:
		if _, ok := field.Value.(bool); !ok {
			return fmt.Errorf("field type %q requires a bool value", field.Type)
		}
	case FieldIP:
		value, ok := field.Value.(netip.Addr)
		if !ok || !value.IsValid() || value.Zone() != "" {
			return fmt.Errorf("field type %q requires a valid unzoned IP address", field.Type)
		}
	case FieldDateTime:
		value, ok := field.Value.(time.Time)
		if !ok || value.IsZero() {
			return fmt.Errorf("field type %q requires a non-zero time.Time value", field.Type)
		}
	default:
		return fmt.Errorf("unsupported typed field kind %q", field.Type)
	}
	return nil
}

// UniversalEvent is the 0.9 source-independent event representation.
//
// IP is nil when an event has no client address. Fields omits attributes that
// were not present; a TypedField entry preserves an explicit empty or zero
// value. Validate is also applied when encoding and decoding JSON.
type UniversalEvent struct {
	Timestamp time.Time             `json:"timestamp"`
	SourceID  string                `json:"source"`
	ParserID  string                `json:"parser"`
	IP        *netip.Addr           `json:"ip,omitempty"`
	Raw       string                `json:"raw,omitempty"`
	Fields    map[string]TypedField `json:"fields,omitempty"`
}

// Validate checks required event metadata, the optional IP, and all fields.
func (event UniversalEvent) Validate() error {
	if event.Timestamp.IsZero() {
		return fmt.Errorf("event timestamp is required")
	}
	if event.SourceID == "" {
		return fmt.Errorf("event source ID is required")
	}
	if event.ParserID == "" {
		return fmt.Errorf("event parser ID is required")
	}
	if event.IP != nil && (!event.IP.IsValid() || event.IP.Zone() != "") {
		return fmt.Errorf("event IP must be a valid unzoned address when present")
	}
	for name, field := range event.Fields {
		if name == "" {
			return fmt.Errorf("event field name must not be empty")
		}
		if err := field.validate(); err != nil {
			return fmt.Errorf("event field %q: %w", name, err)
		}
	}
	return nil
}

// MarshalJSON rejects incomplete events and invalid present values.
func (event UniversalEvent) MarshalJSON() ([]byte, error) {
	if err := event.Validate(); err != nil {
		return nil, err
	}
	type eventJSON UniversalEvent
	return json.Marshal(eventJSON(event))
}

// UnmarshalJSON decodes an event and validates required metadata and fields.
func (event *UniversalEvent) UnmarshalJSON(data []byte) error {
	if event == nil {
		return fmt.Errorf("decode universal event into nil receiver")
	}
	type eventJSON UniversalEvent
	var decoded eventJSON
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	result := UniversalEvent(decoded)
	if err := result.Validate(); err != nil {
		return err
	}
	*event = result
	return nil
}

// FromLegacy adapts a parsed 0.8 record to the source-independent 0.9 model.
// An invalid zero-value legacy IP means that no address was supplied; a
// present but invalid IP in a UniversalEvent is rejected by Validate.
func FromLegacy(sourceID, parserID string, legacy LegacyEvent) (UniversalEvent, error) {
	result := UniversalEvent{
		Timestamp: legacy.Timestamp,
		SourceID:  sourceID,
		ParserID:  parserID,
		Raw:       legacy.RawLine,
	}
	if legacy.IP.IsValid() {
		address := legacy.IP
		result.IP = &address
	}
	if legacyHTTPEvent(legacy) {
		result.Fields = map[string]TypedField{
			"method":          {Type: FieldString, Value: legacy.Method},
			"path":            {Type: FieldString, Value: legacy.Path},
			"query":           {Type: FieldString, Value: legacy.RawQuery},
			"protocol":        {Type: FieldString, Value: legacy.Protocol},
			"status":          {Type: FieldInt, Value: int64(legacy.Status)},
			"user_agent":      {Type: FieldString, Value: legacy.UserAgent},
			"response_origin": {Type: FieldString, Value: legacy.ResponseOrigin},
		}
		if legacy.ResponseBytes != nil {
			result.Fields["bytes"] = TypedField{Type: FieldInt, Value: *legacy.ResponseBytes}
		}
		if legacy.ResponseTimeMillis != nil {
			result.Fields["response_time_ms"] = TypedField{Type: FieldInt, Value: *legacy.ResponseTimeMillis}
		}
	}
	if err := result.Validate(); err != nil {
		return UniversalEvent{}, fmt.Errorf("adapt legacy event: %w", err)
	}
	return result, nil
}

func legacyHTTPEvent(legacy LegacyEvent) bool {
	if legacy.FromJournal {
		return false
	}
	switch legacy.Method {
	case "SSH", "NETFILTER", "NGINX_ERROR":
		return false
	default:
		return true
	}
}

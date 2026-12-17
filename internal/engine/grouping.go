package engine

import (
	"fmt"
	"strconv"

	"github.com/it-nsk/logban/internal/request"
)

type GroupField string

const (
	GroupByIP        GroupField = "ip"
	GroupByUserAgent GroupField = "user_agent"
	GroupByMethod    GroupField = "method"
	GroupByPath      GroupField = "path"
	GroupByStatus    GroupField = "status"
)

type GroupKey string
type keyBuilder func(request.LegacyEvent) (GroupKey, string)

func compileKeyBuilder(field GroupField) (keyBuilder, error) {
	var extract func(request.LegacyEvent) string
	switch field {
	case GroupByIP:
		extract = func(event request.LegacyEvent) string { return event.IP.Unmap().String() }
	case GroupByUserAgent:
		extract = func(event request.LegacyEvent) string { return event.UserAgent }
	case GroupByMethod:
		extract = func(event request.LegacyEvent) string { return event.Method }
	case GroupByPath:
		extract = func(event request.LegacyEvent) string { return event.Path }
	case GroupByStatus:
		extract = func(event request.LegacyEvent) string { return strconv.Itoa(event.Status) }
	default:
		return nil, fmt.Errorf("unsupported group field %q", field)
	}
	return func(event request.LegacyEvent) (GroupKey, string) {
		value := extract(event)
		return GroupKey(value), value
	}, nil
}

package option

import (
	"encoding/json"
	"reflect"
	"strings"
)

// Preserve explicit fields inside composite options too. A stage's false/zero
// values must survive import/export just like their top-level counterparts.
func marshalDesyncExplicit(value reflect.Value, raw json.RawMessage) ([]byte, error) {
	for value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	encoded, err := json.Marshal(value.Interface())
	if err != nil {
		return nil, err
	}
	if value.Kind() == reflect.Slice {
		var original []json.RawMessage
		if json.Unmarshal(raw, &original) != nil {
			return encoded, nil
		}
		items := make([]json.RawMessage, value.Len())
		for i := range value.Len() {
			var previous json.RawMessage
			if i < len(original) {
				previous = original[i]
			}
			items[i], err = marshalDesyncExplicit(value.Index(i), previous)
			if err != nil {
				return nil, err
			}
		}
		return json.Marshal(items)
	}
	if value.Kind() != reflect.Struct {
		return encoded, nil
	}
	var original, fields map[string]json.RawMessage
	if json.Unmarshal(raw, &original) != nil || json.Unmarshal(encoded, &fields) != nil {
		return encoded, nil
	}
	t := value.Type()
	for i := range t.NumField() {
		field := t.Field(i)
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if previous, exists := original[key]; exists && field.IsExported() && !field.Anonymous && key != "" && key != "-" {
			fields[key], err = marshalDesyncExplicit(value.Field(i), previous)
			if err != nil {
				return nil, err
			}
		}
	}
	return json.Marshal(fields)
}

// IsExplicit distinguishes an explicitly configured zero or false from a
// default. NormalizeDesyncOptions retains presence across preset resolution.
func (o DesyncOptions) IsExplicit(key string) bool {
	_, ok := o.present[key]
	return ok
}

package redact

import "reflect"

const maxWalkDepth = 32

func redactDetails(v any, show bool) any {
	if v == nil {
		return nil
	}
	out := redactReflect(reflect.ValueOf(v), "", 0, show)
	if !out.IsValid() || !out.CanInterface() {
		return nil
	}
	return out.Interface()
}

func redactReflect(v reflect.Value, hint string, depth int, show bool) reflect.Value {
	if !v.IsValid() || depth > maxWalkDepth {
		return v
	}
	switch v.Kind() {
	case reflect.String:
		out := reflect.New(v.Type()).Elem()
		out.SetString(redactString(v.String(), hint, show))
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		elem := redactReflect(v.Elem(), hint, depth+1, show)
		ptr := reflect.New(elem.Type())
		if elem.IsValid() && elem.Type().AssignableTo(ptr.Elem().Type()) {
			ptr.Elem().Set(elem)
		}
		return ptr
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		elem := redactReflect(v.Elem(), hint, depth+1, show)
		out := reflect.New(v.Type()).Elem()
		if elem.IsValid() && elem.Type().AssignableTo(out.Type()) {
			out.Set(elem)
		}
		return out
	case reflect.Struct:
		return redactStruct(v, depth, show)
	case reflect.Slice, reflect.Array:
		return redactSlice(v, hint, depth, show)
	case reflect.Map:
		return redactMap(v, hint, depth, show)
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		return out
	default:
		return reflect.Zero(v.Type())
	}
}

func redactStruct(v reflect.Value, depth int, show bool) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	if name, value, ok := headerPair(v); ok {
		redacted := value
		if sensitiveHeader(name) {
			redacted = Placeholder
		} else {
			redacted = redactText(value, show)
		}
		out.FieldByName("Name").SetString(name)
		out.FieldByName("Value").SetString(redacted)
		return out
	}
	for i := 0; i < v.NumField(); i++ {
		field := v.Type().Field(i)
		dst := out.Field(i)
		if field.PkgPath != "" || !dst.CanSet() {
			continue
		}
		dst.Set(redactReflect(v.Field(i), field.Name, depth+1, show))
	}
	return out
}

func headerPair(v reflect.Value) (string, string, bool) {
	if v.Kind() != reflect.Struct || v.NumField() != 2 {
		return "", "", false
	}
	name := v.FieldByName("Name")
	value := v.FieldByName("Value")
	if !name.IsValid() || !value.IsValid() || name.Kind() != reflect.String || value.Kind() != reflect.String {
		return "", "", false
	}
	return name.String(), value.String(), true
}

func redactSlice(v reflect.Value, hint string, depth int, show bool) reflect.Value {
	if v.Kind() == reflect.Slice && v.IsNil() {
		return reflect.Zero(v.Type())
	}
	var out reflect.Value
	if v.Kind() == reflect.Slice {
		out = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
	} else {
		out = reflect.New(v.Type()).Elem()
	}
	for i := 0; i < v.Len(); i++ {
		out.Index(i).Set(redactReflect(v.Index(i), hint, depth+1, show))
	}
	return out
}

func redactMap(v reflect.Value, hint string, depth int, show bool) reflect.Value {
	if v.IsNil() {
		return reflect.Zero(v.Type())
	}
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	iter := v.MapRange()
	for iter.Next() {
		// Keys stay as written. Redacting a key would hide which field it was.
		val := redactReflect(iter.Value(), hint, depth+1, show)
		out.SetMapIndex(iter.Key(), val)
	}
	return out
}

func redactString(s, hint string, show bool) string {
	if s == "" {
		return ""
	}
	if hint == "URL" {
		return redactURL(s, show)
	}
	return redactText(s, show)
}

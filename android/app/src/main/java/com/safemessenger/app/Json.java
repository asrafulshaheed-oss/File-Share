package com.safemessenger.app;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Small self-contained JSON parser/serializer (identical API surface on JVM and Android). */
public final class Json {
    private Json() {}

    public static final Object NULL = new Object();

    public static class JsonObject extends LinkedHashMap<String, Object> {
        public JsonObject() {}
        public JsonObject(JsonObject other) { super(other); }
        public JsonObject put(String k, Object v) { super.put(k, v == null ? NULL : v); return this; }
        public JsonObject put(String k, int v) { super.put(k, v); return this; }
        public JsonObject put(String k, long v) { super.put(k, v); return this; }
        public JsonObject put(String k, double v) { super.put(k, v); return this; }
        public JsonObject put(String k, boolean v) { super.put(k, v); return this; }
        public Object opt(String k) { Object v = get(k); return v == NULL ? null : v; }
        public boolean has(String k) { return containsKey(k); }
        public JsonObject remove(String k) { super.remove(k); return this; }
        public Iterator<String> keys() { return new ArrayList<>(keySet()).iterator(); }
        public String getString(String k) {
            Object v = get(k);
            if (v == null || v == NULL) throw new IllegalArgumentException("missing " + k);
            if (v instanceof String) return (String) v;
            return String.valueOf(v);
        }
        public String optString(String k) { return optString(k, ""); }
        public String optString(String k, String def) {
            Object v = get(k);
            if (v == null || v == NULL) return def;
            return v instanceof String ? (String) v : String.valueOf(v);
        }
        public JsonObject getJSONObject(String k) {
            Object v = get(k);
            if (!(v instanceof JsonObject)) throw new IllegalArgumentException("not object: " + k);
            return (JsonObject) v;
        }
        public JsonObject optJSONObject(String k) {
            Object v = get(k);
            return v instanceof JsonObject ? (JsonObject) v : null;
        }
        public JsonArray getJSONArray(String k) {
            Object v = get(k);
            if (!(v instanceof JsonArray)) throw new IllegalArgumentException("not array: " + k);
            return (JsonArray) v;
        }
        public JsonArray optJSONArray(String k) {
            Object v = get(k);
            return v instanceof JsonArray ? (JsonArray) v : null;
        }
        public int optInt(String k, int def) {
            Object v = get(k);
            if (v instanceof Number) return ((Number) v).intValue();
            if (v instanceof String) { try { return Integer.parseInt((String) v); } catch (Exception ignored) {} }
            return def;
        }
        public int getInt(String k) { return optInt(k, 0); }
        public long optLong(String k, long def) {
            Object v = get(k);
            if (v instanceof Number) return ((Number) v).longValue();
            if (v instanceof String) { try { return Long.parseLong((String) v); } catch (Exception ignored) {} }
            return def;
        }
        public long getLong(String k) { return optLong(k, 0); }
        public double optDouble(String k, double def) {
            Object v = get(k);
            if (v instanceof Number) return ((Number) v).doubleValue();
            if (v instanceof String) { try { return Double.parseDouble((String) v); } catch (Exception ignored) {} }
            return def;
        }
        public double getDouble(String k) { return optDouble(k, 0); }
        public boolean optBoolean(String k, boolean def) {
            Object v = get(k);
            if (v instanceof Boolean) return (Boolean) v;
            if (v instanceof Number) return ((Number) v).intValue() != 0;
            if (v instanceof String) return "true".equalsIgnoreCase((String) v) || "1".equals(v);
            return def;
        }
        public boolean getBoolean(String k) { return optBoolean(k, false); }
        public String toString() { return Json.stringify(this); }
        public String toString(int indent) { return Json.stringifyPretty(this, indent); }
    }

    public static class JsonArray extends ArrayList<Object> {
        public JsonArray() {}
        public JsonArray put(Object v) { add(v == null ? NULL : v); return this; }
        public Object opt(int i) {
            if (i < 0 || i >= size()) return null;
            Object v = super.get(i);
            return v == NULL ? null : v;
        }
        public Object get(int i) { return opt(i); }
        public JsonObject optJSONObject(int i) {
            Object v = opt(i);
            return v instanceof JsonObject ? (JsonObject) v : null;
        }
        public JsonObject getJSONObject(int i) {
            Object v = opt(i);
            if (!(v instanceof JsonObject)) throw new IllegalArgumentException("not object at " + i);
            return (JsonObject) v;
        }
        public JsonArray optJSONArray(int i) {
            Object v = opt(i);
            return v instanceof JsonArray ? (JsonArray) v : null;
        }
        public String optString(int i, String def) {
            Object v = opt(i);
            return v == null ? def : String.valueOf(v);
        }
        public int length() { return size(); }
        public String toString() { return Json.stringify(this); }
    }

    public static String stringify(Object o) {
        StringBuilder sb = new StringBuilder();
        write(o, sb, -1, 0);
        return sb.toString();
    }

    public static String stringifyPretty(Object o, int indent) {
        StringBuilder sb = new StringBuilder();
        write(o, sb, Math.max(0, indent), 0);
        return sb.toString();
    }

    private static void write(Object o, StringBuilder sb, int indent, int depth) {
        if (o == null || o == NULL) { sb.append("null"); return; }
        if (o instanceof JsonObject) {
            JsonObject m = (JsonObject) o;
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : m.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                if (indent >= 0) newlineIndent(sb, indent, depth + 1);
                writeString(e.getKey(), sb);
                sb.append(indent >= 0 ? ": " : ":");
                write(e.getValue(), sb, indent, depth + 1);
            }
            if (indent >= 0 && !m.isEmpty()) newlineIndent(sb, indent, depth);
            sb.append('}');
        } else if (o instanceof JsonArray) {
            JsonArray a = (JsonArray) o;
            sb.append('[');
            for (int i = 0; i < a.size(); i++) {
                if (i > 0) sb.append(',');
                if (indent >= 0) newlineIndent(sb, indent, depth + 1);
                write(a.get(i), sb, indent, depth + 1);
            }
            if (indent >= 0 && !a.isEmpty()) newlineIndent(sb, indent, depth);
            sb.append(']');
        } else if (o instanceof String) {
            writeString((String) o, sb);
        } else if (o instanceof Boolean) {
            sb.append(((Boolean) o) ? "true" : "false");
        } else if (o instanceof Number) {
            if (o instanceof Double || o instanceof Float) {
                double d = ((Number) o).doubleValue();
                if (Double.isNaN(d) || Double.isInfinite(d)) sb.append("null");
                else if (d == Math.rint(d) && Math.abs(d) < 1e15) sb.append((long) d);
                else sb.append(d);
            } else sb.append(((Number) o).longValue());
        } else {
            writeString(String.valueOf(o), sb);
        }
    }

    private static void newlineIndent(StringBuilder sb, int indent, int depth) {
        sb.append('\n');
        for (int i = 0; i < indent * depth; i++) sb.append(' ');
    }

    private static void writeString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    public static Object parse(String s) {
        Parser p = new Parser(s);
        Object v = p.value();
        p.ws();
        if (p.i != p.s.length()) throw new IllegalArgumentException("trailing JSON data");
        return v;
    }

    public static JsonObject parseObject(String s) {
        Object v = parse(s);
        if (!(v instanceof JsonObject)) throw new IllegalArgumentException("JSON object expected");
        return (JsonObject) v;
    }

    private static final class Parser {
        final String s;
        int i = 0;
        Parser(String s) { this.s = s; }
        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t') i++;
                else break;
            }
        }
        Object value() {
            ws();
            if (i >= s.length()) throw new IllegalArgumentException("unexpected end of JSON");
            char c = s.charAt(i);
            if (c == '{') return object();
            if (c == '[') return array();
            if (c == '"') return string();
            if (c == 't') { expect("true"); return Boolean.TRUE; }
            if (c == 'f') { expect("false"); return Boolean.FALSE; }
            if (c == 'n') { expect("null"); return NULL; }
            return number();
        }
        void expect(String lit) {
            if (!s.startsWith(lit, i)) throw new IllegalArgumentException("bad JSON literal");
            i += lit.length();
        }
        JsonObject object() {
            JsonObject o = new JsonObject();
            i++; // {
            ws();
            if (i < s.length() && s.charAt(i) == '}') { i++; return o; }
            while (true) {
                ws();
                String k = string();
                ws();
                if (i >= s.length() || s.charAt(i) != ':') throw new IllegalArgumentException("expected ':'");
                i++;
                Object v = value();
                o.put(k, v);
                ws();
                if (i >= s.length()) throw new IllegalArgumentException("unterminated object");
                char c = s.charAt(i++);
                if (c == '}') return o;
                if (c != ',') throw new IllegalArgumentException("expected ',' or '}'");
            }
        }
        JsonArray array() {
            JsonArray a = new JsonArray();
            i++; // [
            ws();
            if (i < s.length() && s.charAt(i) == ']') { i++; return a; }
            while (true) {
                a.add(value());
                ws();
                if (i >= s.length()) throw new IllegalArgumentException("unterminated array");
                char c = s.charAt(i++);
                if (c == ']') return a;
                if (c != ',') throw new IllegalArgumentException("expected ',' or ']'");
            }
        }
        String string() {
            ws();
            if (i >= s.length() || s.charAt(i) != '"') throw new IllegalArgumentException("expected string");
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (i >= s.length()) throw new IllegalArgumentException("bad escape");
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (i + 4 > s.length()) throw new IllegalArgumentException("bad unicode escape");
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                            break;
                        default: throw new IllegalArgumentException("bad escape");
                    }
                } else sb.append(c);
            }
            throw new IllegalArgumentException("unterminated string");
        }
        Object number() {
            int start = i;
            if (i < s.length() && (s.charAt(i) == '-' || s.charAt(i) == '+')) i++;
            boolean isFloat = false;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c >= '0' && c <= '9') { i++; }
                else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') { isFloat = true; i++; }
                else break;
            }
            String tok = s.substring(start, i);
            if (tok.isEmpty()) throw new IllegalArgumentException("bad number");
            try {
                if (!isFloat) return Long.parseLong(tok);
                return Double.parseDouble(tok);
            } catch (Exception e) {
                throw new IllegalArgumentException("bad number: " + tok);
            }
        }
    }
}

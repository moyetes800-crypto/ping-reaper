package com.pingreaper.app;

import java.util.*;

/** Zero-dependency strict JSON parser & serializer for pure Java / Android. */
public final class MiniJson {
    private final String s;
    private int i = 0;

    private MiniJson(String s) {
        this.s = s == null ? "" : s;
    }

    public static Object parse(String json) {
        if (json == null || json.trim().isEmpty()) return null;
        MiniJson p = new MiniJson(json);
        return p.readValue();
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        Object o = parse(json);
        if (o instanceof Map) return (Map<String, Object>) o;
        return new LinkedHashMap<>();
    }

    private void skipWs() {
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
            else break;
        }
    }

    private Object readValue() {
        skipWs();
        if (i >= s.length()) return null;
        char c = s.charAt(i);
        if (c == '{') return readObject();
        if (c == '[') return readArray();
        if (c == '"') return readString();
        if (c == 't') { i += 4; return Boolean.TRUE; }
        if (c == 'f') { i += 5; return Boolean.FALSE; }
        if (c == 'n') { i += 4; return null; }
        return readNumber();
    }

    private Map<String, Object> readObject() {
        Map<String, Object> map = new LinkedHashMap<>();
        i++; // '{'
        skipWs();
        if (i < s.length() && s.charAt(i) == '}') { i++; return map; }
        while (i < s.length()) {
            skipWs();
            if (i >= s.length() || s.charAt(i) != '"') break;
            String key = readString();
            skipWs();
            if (i < s.length() && s.charAt(i) == ':') i++;
            Object val = readValue();
            map.put(key, val);
            skipWs();
            if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
            if (i < s.length() && s.charAt(i) == '}') { i++; break; }
            break;
        }
        return map;
    }

    private List<Object> readArray() {
        List<Object> list = new ArrayList<>();
        i++; // '['
        skipWs();
        if (i < s.length() && s.charAt(i) == ']') { i++; return list; }
        while (i < s.length()) {
            list.add(readValue());
            skipWs();
            if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
            if (i < s.length() && s.charAt(i) == ']') { i++; break; }
            break;
        }
        return list;
    }

    private String readString() {
        StringBuilder sb = new StringBuilder();
        i++; // '"'
        while (i < s.length()) {
            char c = s.charAt(i++);
            if (c == '"') break;
            if (c == '\\' && i < s.length()) {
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
                        if (i + 4 <= s.length()) {
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                        }
                        break;
                    default: sb.append(e); break;
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private Number readNumber() {
        int start = i;
        boolean isFloat = false;
        while (i < s.length()) {
            char c = s.charAt(i);
            if ((c >= '0' && c <= '9') || c == '-' || c == '+') { i++; }
            else if (c == '.' || c == 'e' || c == 'E') { isFloat = true; i++; }
            else break;
        }
        String tok = s.substring(start, i);
        if (tok.isEmpty()) return 0;
        try {
            if (isFloat) return Double.parseDouble(tok);
            long lv = Long.parseLong(tok);
            if (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) return (int) lv;
            return lv;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    public static String stringify(Object obj) {
        StringBuilder sb = new StringBuilder();
        writeVal(sb, obj);
        return sb.toString();
    }

    private static void writeVal(StringBuilder sb, Object obj) {
        if (obj == null) {
            sb.append("null");
        } else if (obj instanceof Boolean) {
            sb.append(((Boolean) obj) ? "true" : "false");
        } else if (obj instanceof Number) {
            double d = ((Number) obj).doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) sb.append("0");
            else sb.append(obj.toString());
        } else if (obj instanceof String) {
            writeStr(sb, (String) obj);
        } else if (obj instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) obj).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeStr(sb, String.valueOf(e.getKey()));
                sb.append(':');
                writeVal(sb, e.getValue());
            }
            sb.append('}');
        } else if (obj instanceof Collection) {
            sb.append('[');
            boolean first = true;
            for (Object item : (Collection<?>) obj) {
                if (!first) sb.append(',');
                first = false;
                writeVal(sb, item);
            }
            sb.append(']');
        } else {
            writeStr(sb, String.valueOf(obj));
        }
    }

    private static void writeStr(StringBuilder sb, String str) {
        sb.append('"');
        for (int k = 0; k < str.length(); k++) {
            char c = str.charAt(k);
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

    public static String str(Map<String, Object> m, String key, String def) {
        if (m == null) return def;
        Object v = m.get(key);
        return v == null ? def : String.valueOf(v);
    }

    public static boolean bool(Map<String, Object> m, String key, boolean def) {
        if (m == null) return def;
        Object v = m.get(key);
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof String) return "true".equalsIgnoreCase((String) v) || "1".equals(v);
        if (v instanceof Number) return ((Number) v).intValue() != 0;
        return def;
    }

    public static int num(Map<String, Object> m, String key, int def) {
        if (m == null) return def;
        Object v = m.get(key);
        if (v instanceof Number) return ((Number) v).intValue();
        if (v instanceof String) {
            try { return Integer.parseInt(((String) v).trim()); } catch (Exception ignored) {}
        }
        return def;
    }
}

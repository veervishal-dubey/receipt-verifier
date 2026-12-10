#pragma once
#include <cctype>
#include <cstdint>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace json_min {

struct Value;
using Object = std::map<std::string, Value>;
using Array = std::vector<Value>;

struct Value {
    using Variant = std::variant<std::nullptr_t, bool, std::uint64_t, std::int64_t, std::string, Array, Object>;
    Variant data;

    Value() : data(nullptr) {}
    Value(std::nullptr_t) : data(nullptr) {}
    Value(bool b) : data(b) {}
    Value(std::uint64_t u) : data(u) {}
    Value(std::int64_t i) : data(i) {}
    Value(int i) : data(static_cast<std::int64_t>(i)) {}
    Value(const char* s) : data(std::string(s)) {}
    Value(std::string s) : data(std::move(s)) {}
    Value(Array a) : data(std::move(a)) {}
    Value(Object o) : data(std::move(o)) {}

    bool isNull() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool isBool() const { return std::holds_alternative<bool>(data); }
    bool isUInt() const { return std::holds_alternative<std::uint64_t>(data); }
    bool isInt() const { return std::holds_alternative<std::int64_t>(data); }
    bool isString() const { return std::holds_alternative<std::string>(data); }
    bool isArray() const { return std::holds_alternative<Array>(data); }
    bool isObject() const { return std::holds_alternative<Object>(data); }

    const std::string& asString() const {
        if (!isString()) throw std::runtime_error("Expected JSON string");
        return std::get<std::string>(data);
    }

    std::uint64_t asUInt64() const {
        if (isUInt()) return std::get<std::uint64_t>(data);
        if (isInt()) {
            auto v = std::get<std::int64_t>(data);
            if (v < 0) throw std::runtime_error("Expected non-negative integer");
            return static_cast<std::uint64_t>(v);
        }
        throw std::runtime_error("Expected JSON unsigned integer");
    }

    const Object& asObject() const {
        if (!isObject()) throw std::runtime_error("Expected JSON object");
        return std::get<Object>(data);
    }

    const Value* find(const std::string& key) const {
        if (!isObject()) return nullptr;
        const auto& obj = std::get<Object>(data);
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }
};

class Parser {
public:
    explicit Parser(const std::string& input) : src_(input), pos_(0) {}

    Value parse() {
        skipWs();
        Value v = parseValue(0);
        skipWs();
        if (pos_ != src_.size()) {
            throw std::runtime_error("Trailing characters in JSON");
        }
        return v;
    }

private:
    const std::string& src_;
    std::size_t pos_;

    void skipWs() {
        while (pos_ < src_.size() && (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\r' || src_[pos_] == '\n')) {
            ++pos_;
        }
    }

    char peek() const {
        if (pos_ >= src_.size()) throw std::runtime_error("Unexpected end of JSON");
        return src_[pos_];
    }

    char get() {
        char c = peek();
        ++pos_;
        return c;
    }

    Value parseValue(int depth) {
        if (depth > 32) throw std::runtime_error("JSON nesting depth exceeded");
        skipWs();
        char c = peek();
        if (c == '{') return parseObject(depth + 1);
        if (c == '[') return parseArray(depth + 1);
        if (c == '"') return Value(parseString());
        if (c == 't') { expect("true"); return Value(true); }
        if (c == 'f') { expect("false"); return Value(false); }
        if (c == 'n') { expect("null"); return Value(nullptr); }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) return parseNumber();
        throw std::runtime_error("Invalid JSON value");
    }

    void expect(const char* lit) {
        for (const char* p = lit; *p; ++p) {
            if (get() != *p) throw std::runtime_error("Invalid JSON literal");
        }
    }

    static void appendUtf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            throw std::runtime_error("Invalid Unicode code point");
        }
    }

    std::uint32_t parseHex4() {
        std::uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = get();
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<std::uint32_t>(c - 'A' + 10);
            else throw std::runtime_error("Invalid hex escape in JSON string");
        }
        return val;
    }

    std::string parseString() {
        if (get() != '"') throw std::runtime_error("Expected '\"'");
        std::string out;
        while (true) {
            char c = get();
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < 0x20) {
                throw std::runtime_error("Unescaped control char in JSON string");
            }
            if (c == '\\') {
                char esc = get();
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t cp = parseHex4();
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (get() != '\\' || get() != 'u') {
                                throw std::runtime_error("Invalid UTF-16 surrogate pair");
                            }
                            std::uint32_t low = parseHex4();
                            if (low < 0xDC00 || low > 0xDFFF) {
                                throw std::runtime_error("Invalid low surrogate");
                            }
                            cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                        }
                        appendUtf8(out, cp);
                        break;
                    }
                    default:
                        throw std::runtime_error("Invalid escape in JSON string");
                }
            } else {
                out.push_back(c);
            }
        }
        return out;
    }

    Value parseNumber() {
        bool neg = false;
        if (peek() == '-') {
            neg = true;
            get();
        }
        if (pos_ >= src_.size() || !std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            throw std::runtime_error("Invalid JSON number");
        }
        std::size_t start = pos_;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
            ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            throw std::runtime_error("Floating-point numbers are not accepted for integer fields");
        }
        std::string numStr = src_.substr(start, pos_ - start);
        if (neg) {
            std::int64_t val = std::stoll("-" + numStr);
            return Value(val);
        }
        std::uint64_t val = std::stoull(numStr);
        return Value(val);
    }

    Value parseArray(int depth) {
        get(); // '['
        Array arr;
        skipWs();
        if (peek() == ']') {
            get();
            return Value(std::move(arr));
        }
        while (true) {
            arr.push_back(parseValue(depth));
            skipWs();
            char c = get();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
        return Value(std::move(arr));
    }

    Value parseObject(int depth) {
        get(); // '{'
        Object obj;
        skipWs();
        if (peek() == '}') {
            get();
            return Value(std::move(obj));
        }
        while (true) {
            skipWs();
            std::string key = parseString();
            skipWs();
            if (get() != ':') throw std::runtime_error("Expected ':' in JSON object");
            Value val = parseValue(depth);
            obj[std::move(key)] = std::move(val);
            skipWs();
            char c = get();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
        return Value(std::move(obj));
    }
};

inline std::string escapeString(const std::string& s) {
    std::ostringstream oss;
    oss << '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    oss << buf;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    oss << '"';
    return oss.str();
}

inline std::string stringify(const Value& v) {
    if (v.isNull()) return "null";
    if (v.isBool()) return std::get<bool>(v.data) ? "true" : "false";
    if (v.isUInt()) return std::to_string(std::get<std::uint64_t>(v.data));
    if (v.isInt()) return std::to_string(std::get<std::int64_t>(v.data));
    if (v.isString()) return escapeString(std::get<std::string>(v.data));
    if (v.isArray()) {
        std::ostringstream oss;
        oss << '[';
        const auto& arr = std::get<Array>(v.data);
        for (std::size_t i = 0; i < arr.size(); ++i) {
            if (i > 0) oss << ',';
            oss << stringify(arr[i]);
        }
        oss << ']';
        return oss.str();
    }
    std::ostringstream oss;
    oss << '{';
    const auto& obj = std::get<Object>(v.data);
    bool first = true;
    for (const auto& [k, val] : obj) {
        if (!first) oss << ',';
        first = false;
        oss << escapeString(k) << ':' << stringify(val);
    }
    oss << '}';
    return oss.str();
}

} // namespace json_min

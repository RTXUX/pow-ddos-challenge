local ok, cjson = pcall(require, "cjson.safe")
if ok then return cjson end

-- The stock u-sb nginx image includes json-c. Let its bounded parser
-- handle untrusted input, copying only the fields consumed by verify().
local ffi = require "ffi"
local json = ffi.load("libjson-c.so.5")
ffi.cdef[[
    struct json_tokener *json_tokener_new(void);
    void json_tokener_set_flags(struct json_tokener *, int);
    struct json_object *json_tokener_parse_ex(struct json_tokener *, const char *, int);
    size_t json_tokener_get_parse_end(struct json_tokener *);
    void json_tokener_free(struct json_tokener *);
    int json_object_put(struct json_object *);
    int json_object_get_type(const struct json_object *);
    struct json_object *json_object_object_get(const struct json_object *, const char *);
    const char *json_object_get_string(struct json_object *);
    int json_object_get_string_len(const struct json_object *);
    double json_object_get_double(const struct json_object *);
]]

local STRICT = 1
local DOUBLE, INT, OBJECT, STRING = 2, 3, 4, 6
local M = {}

local function string_field(obj, key)
    local value = json.json_object_object_get(obj, key)
    if value ~= nil and json.json_object_get_type(value) == STRING then
        return ffi.string(json.json_object_get_string(value), json.json_object_get_string_len(value))
    end
end

function M.decode(raw)
    local tok = json.json_tokener_new()
    if tok == nil then return nil end
    json.json_tokener_set_flags(tok, STRICT)
    local obj = json.json_tokener_parse_ex(tok, raw, #raw)
    local complete = json.json_tokener_get_parse_end(tok) == #raw
    json.json_tokener_free(tok)
    if obj == nil then return nil end

    local body
    if complete and json.json_object_get_type(obj) == OBJECT then
        body = {
            challenge = string_field(obj, "challenge"),
            nonce = string_field(obj, "nonce"),
            ms = string_field(obj, "ms"),
        }
        local ms = json.json_object_object_get(obj, "ms")
        local kind = ms ~= nil and json.json_object_get_type(ms)
        if kind == INT or kind == DOUBLE then body.ms = json.json_object_get_double(ms) end
    end
    json.json_object_put(obj)
    return body
end

-- Responses contain only server-generated objects, strings, counters
-- and booleans. No request data or arbitrary Lua tables are serialized.
local function quote(s)
    return '"' .. s:gsub('[%z\1-\31"\\]', function(c)
        return string.format("\\u%04x", c:byte())
    end) .. '"'
end

function M.encode(v)
    if type(v) == "string" then return quote(v) end
    if type(v) ~= "table" then return tostring(v) end
    local fields = {}
    for k, value in pairs(v) do
        fields[#fields + 1] = quote(k) .. ":" .. M.encode(value)
    end
    return "{" .. table.concat(fields, ",") .. "}"
end

return M

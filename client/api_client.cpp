#include "api_client.h"

#include <cctype>

namespace {

bool has_whitespace(const std::string &s) {
    for (unsigned char c : s) {
        if (std::isspace(c)) return true;
    }
    return false;
}

bool parse_port(const std::string &s, int &port_out) {
    if (s.empty() || s.size() > 5) return false;
    int val = 0;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
        val = val * 10 + (c - '0');
    }
    if (val < 1 || val > 65535) return false;
    port_out = val;
    return true;
}

bool parse_authority(const std::string &auth, std::string &host_out, int &port_out) {
    if (auth.empty() || has_whitespace(auth)) return false;

    if (auth.front() == '[') {
        size_t close = auth.find(']');
        if (close == std::string::npos || close == 1) return false;
        std::string h = auth.substr(1, close - 1);
        std::string rest = auth.substr(close + 1);
        if (rest.empty()) {
            host_out = h;
            port_out = 80;
            return true;
        }
        if (rest.front() != ':' || !parse_port(rest.substr(1), port_out)) return false;
        host_out = h;
        return true;
    }

    size_t colon = auth.find(':');
    if (colon == std::string::npos) {
        host_out = auth;
        port_out = 80;
        return true;
    }
    // Khong chap nhan nhieu dau ':' ngoai IPv6 da boc [...]
    if (auth.find(':', colon + 1) != std::string::npos) return false;
    std::string h = auth.substr(0, colon);
    if (h.empty() || !parse_port(auth.substr(colon + 1), port_out)) return false;
    host_out = h;
    return true;
}

bool valid_token(const std::string &tok) {
    if (tok.empty() || has_whitespace(tok)) return false;
    return tok.find('/') == std::string::npos && tok.find('?') == std::string::npos;
}

} // namespace

bool parse_share_url(const std::string &url, std::string &host, int &port, std::string &token, std::string &key_b64) {
    host.clear();
    port = 0;
    token.clear();
    key_b64.clear();

    const std::string prefix = "http://";
    if (url.compare(0, prefix.size(), prefix) != 0) return false;

    std::string rest = url.substr(prefix.size());
    std::string parsed_key;
    size_t hash_pos = rest.find('#');
    if (hash_pos != std::string::npos) {
        parsed_key = rest.substr(hash_pos + 1);
        if (parsed_key.empty() || has_whitespace(parsed_key)) return false;
        rest.resize(hash_pos);
    }

    size_t slash_pos = rest.find('/');
    if (slash_pos == std::string::npos) return false;

    std::string authority = rest.substr(0, slash_pos);
    std::string path = rest.substr(slash_pos);

    const std::string share_prefix = "/s/";
    if (path.compare(0, share_prefix.size(), share_prefix) != 0) return false;

    std::string parsed_token = path.substr(share_prefix.size());
    if (!valid_token(parsed_token)) return false;

    std::string parsed_host;
    int parsed_port = 0;
    if (!parse_authority(authority, parsed_host, parsed_port)) return false;

    host = std::move(parsed_host);
    port = parsed_port;
    token = std::move(parsed_token);
    key_b64 = std::move(parsed_key);
    return true;
}

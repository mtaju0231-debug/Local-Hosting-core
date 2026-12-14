#include <algorithm>
#include <cctype>
#include <cstring>
#include <regex>
#include <sstream>
#include <string>
#include <vector>


namespace {


std::string to_upper(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}


std::string to_lower(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}


std::string json_escape(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u00" << std::hex << (int)c << std::dec;
                } else {
                    oss << c;
                }
        }
    }
    return oss.str();
}


bool contains_any(const std::string& upper_text, const std::vector<std::string>& keywords) {
    for (const auto& kw : keywords) {
        if (upper_text.find(kw) != std::string::npos) {
            return true;
        }
    }
    return false;
}


bool has_utf8_range(const std::string& s, unsigned char b1, unsigned char lo, unsigned char hi) {
    for (size_t i = 0; i + 2 < s.size(); ++i) {
        unsigned char c0 = static_cast<unsigned char>(s[i]);
        unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
        if (c0 == b1 && c1 >= lo && c1 <= hi) {
            return true;
        }
    }
    return false;
}


std::string alloc_c_string(const std::string& s) {
    return s;
}


const std::regex kEmailRegex(R"(\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b)");
const std::regex kPhoneRegex(R"((?:\+?\d{1,3}[\s-]?)?(?:\d{2,4}[\s.-]?){2,4}\d{2,5})");
const std::regex kCardRegex(R"((?:\d[\s-]?){12,15}\d)");
const std::regex kTokenRegex(
    R"(\b(api[_-]?key|secret|bearer|password|token|authorization)\b\s*[:=]\s*['"]?([^\s'";,]{4,256}))",
    std::regex::icase
);
const std::regex kNumberRegex(R"(\d+)");
const std::regex kDangerRegex(
    R"(\b(__import__|eval|exec|compile|subprocess|os\.system|os\.popen|shutil\.rmtree|open)\s*\()",
    std::regex::icase
);


} // namespace


extern "C" {


void free_c_buffer(char* ptr) {
    delete[] ptr;
}


char* cpp_scrub_pii(const char* input_text, int max_scan_chars) {
    std::string text = input_text ? input_text : "";
    int limit = (max_scan_chars > 0) ? max_scan_chars : 200000;
    bool truncated = false;
    if (static_cast<int>(text.size()) > limit) {
        text = text.substr(0, static_cast<size_t>(limit));
        truncated = true;
    }


    std::string out = std::regex_replace(text, kTokenRegex, "$1=[REDACTED]");
    out = std::regex_replace(out, kEmailRegex, "[REDACTED_EMAIL]");
    out = std::regex_replace(out, kCardRegex, "[REDACTED_CARD_OR_ID]");
    out = std::regex_replace(out, kPhoneRegex, "[REDACTED_PHONE]");


    if (truncated) {
        out += "\n...[TRUNCATED_FOR_SAFE_SCRUB]...";
    }


    char* heap_buf = new char[out.size() + 1];
    std::memcpy(heap_buf, out.c_str(), out.size() + 1);
    return heap_buf;
}


char* cpp_scan_code_risks(const char* code_text) {
    std::string text = code_text ? code_text : "";
    if (text.size() > 500000) {
        text = text.substr(0, 500000);
    }


    std::vector<std::string> found;
    auto begin = std::sregex_iterator(text.begin(), text.end(), kDangerRegex);
    auto end = std::sregex_iterator();
    for (auto it = begin; it != end; ++it) {
        std::string token = to_lower((*it)[1].str());
        if (std::find(found.begin(), found.end(), token) == found.end()) {
            found.push_back(token);
        }
    }
    std::sort(found.begin(), found.end());


    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < found.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape(found[i]) << "\"";
    }
    oss << "]";


    std::string json_str = oss.str();
    char* heap_buf = new char[json_str.size() + 1];
    std::memcpy(heap_buf, json_str.c_str(), json_str.size() + 1);
    return heap_buf;
}


char* cpp_evaluate_payload(
    const char* payload_c,
    const char* custom_rules_json_c,
    int is_dup,
    int hour_utc,
    int json_syntax_invalid
) {
    std::string payload = payload_c ? payload_c : "";
    std::string upper = to_upper(payload);
    std::string custom_json = custom_rules_json_c ? custom_rules_json_c : "[]";


    struct RuleItem {
        std::string logic;
        std::string detail;
    };
    std::vector<RuleItem> matched;


    if (contains_any(upper, {"ALERT", "URGENT", "CRITICAL", "EMERGENCY"})) {
        matched.push_back({"alert_signal", "Urgent alert condition"});
    }
    if (contains_any(upper, {"ERROR", "FAILED", "FAIL", "CRASH", "OFFLINE"})) {
        matched.push_back({"error_signal", "Error or failure condition"});
    }
    if (contains_any(upper, {"BREACH", "UNAUTHORIZED", "DENIED", "INTRUSION"})) {
        matched.push_back({"security_signal", "Security check triggered"});
    }
    if (contains_any(upper, {"RUN", "START", "STOP", "SYNC", "DISPATCH", "ROUTE"})) {
        matched.push_back({"task_trigger", "Agent task or routing signal"});
    }
    if (contains_any(upper, {"OK", "READY", "ACTIVE", "ONLINE", "DONE"})) {
        matched.push_back({"status_ok", "Healthy/active status"});
    }


    if (!custom_json.empty() && custom_json != "[]") {
        std::string upper_rules = to_upper(custom_json);
        if (upper_rules.find("CUSTOM") != std::string::npos && upper.find("CUSTOM") != std::string::npos) {
            matched.push_back({"custom_rule_hint", "Matched custom rule keyword"});
        }
    }


    std::vector<std::string> pii_types;
    std::string pii_sample = payload.substr(0, std::min<size_t>(payload.size(), 200000));
    if (std::regex_search(pii_sample, kEmailRegex)) pii_types.push_back("email");
    if (std::regex_search(pii_sample, kPhoneRegex)) pii_types.push_back("phone");
    if (std::regex_search(pii_sample, kCardRegex)) pii_types.push_back("card_or_long_id");
    if (std::regex_search(pii_sample, kTokenRegex)) pii_types.push_back("secret_or_token");


    if (!pii_types.empty()) {
        std::ostringstream d;
        d << "PII/secret patterns found: [";
        for (size_t i = 0; i < pii_types.size(); ++i) {
            if (i > 0) d << ", ";
            d << pii_types[i];
        }
        d << "]";
        matched.push_back({"pii_detected", d.str()});
    }


    if (json_syntax_invalid) {
        matched.push_back({"malformed_json_hint", "Invalid or truncated JSON detected"});
    }


    std::string num_sample = payload.substr(0, std::min<size_t>(payload.size(), 100000));
    if (std::regex_search(num_sample, kNumberRegex)) {
        matched.push_back({"has_number", "Numeric value detected"});
    }


    std::string lang_sample = payload.substr(0, std::min<size_t>(payload.size(), 50000));
    if (has_utf8_range(lang_sample, 0xE0, 0xA6, 0xA7)) {
        matched.push_back({"has_bangla", "Bangla text detected"});
    }
    if (has_utf8_range(lang_sample, 0xD8, 0x80, 0xDB)) {
        matched.push_back({"has_arabic", "Arabic text detected"});
    }


    if (payload.size() > 10000) {
        matched.push_back({"high_volume_payload", "Payload > 10000 chars"});
    }
    if (is_dup) {
        matched.push_back({"duplicate_last_payload", "Matches previous payload for this agent"});
    }


    int safe_hour = ((hour_utc % 24) + 24) % 24;
    char hr_buf[16];
    std::snprintf(hr_buf, sizeof(hr_buf), "UTC hour: %02d:00", safe_hour);
    matched.push_back({"utc_day_part", hr_buf});


    int risk_score = 5;
    auto has_logic = [&](const std::string& name) {
        for (const auto& m : matched) {
            if (m.logic == name) return true;
        }
        return false;
    };


    if (has_logic("pii_detected")) risk_score += 35;
    if (has_logic("security_signal")) risk_score += 35;
    if (has_logic("alert_signal")) risk_score += 20;
    if (has_logic("error_signal")) risk_score += 15;
    if (has_logic("malformed_json_hint")) risk_score += 15;
    if (has_logic("high_volume_payload")) risk_score += 10;
    if (has_logic("duplicate_last_payload")) risk_score += 5;
    risk_score = std::min(100, risk_score);


    std::string severity = "low";
    std::string action = "allow";
    if (risk_score >= 70) {
        severity = "critical";
        action = "quarantine_or_escalate";
    } else if (risk_score >= 40) {
        severity = "high";
        action = "mask_and_alert";
    } else if (risk_score >= 20) {
        severity = "medium";
        action = "monitor_closely";
    }


    std::ostringstream oss;
    oss << "{";
    oss << "\"matched_logics\":[";
    for (size_t i = 0; i < matched.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"logic\":\"" << json_escape(matched[i].logic)
            << "\",\"detail\":\"" << json_escape(matched[i].detail) << "\"}";
    }
    oss << "],";
    oss << "\"intelligence\":{";
    oss << "\"risk_score\":" << risk_score << ",";
    oss << "\"severity\":\"" << json_escape(severity) << "\",";
    oss << "\"recommended_action\":\"" << json_escape(action) << "\",";
    oss << "\"pii_detected\":[";
    for (size_t i = 0; i < pii_types.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << json_escape(pii_types[i]) << "\"";
    }
    oss << "],";
    oss << "\"matched_count\":" << matched.size();
    oss << "}}";


    std::string result_json = oss.str();
    char* heap_buf = new char[result_json.size() + 1];
    std::memcpy(heap_buf, result_json.c_str(), result_json.size() + 1);
    return heap_buf;
}


} // extern "C"
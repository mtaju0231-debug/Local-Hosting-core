# cython: language_level=3
# distutils: language=c++


import json


cdef extern from *:
    """
    extern "C" {
        void free_c_buffer(char* ptr);
        char* cpp_scrub_pii(const char* input_text, int max_scan_chars);
        char* cpp_scan_code_risks(const char* code_text);
        char* cpp_evaluate_payload(
            const char* payload_c,
            const char* custom_rules_json_c,
            int is_dup,
            int hour_utc,
            int json_syntax_invalid
        );
    }
    """
    void free_c_buffer(char* ptr)
    char* cpp_scrub_pii(const char* input_text, int max_scan_chars)
    char* cpp_scan_code_risks(const char* code_text)
    char* cpp_evaluate_payload(
        const char* payload_c,
        const char* custom_rules_json_c,
        int is_dup,
        int hour_utc,
        int json_syntax_invalid
    )


cdef str _consume_c_string(char* ptr):
    if ptr == NULL:
        return ""
    cdef str out
    try:
        out = ptr.decode("utf-8", errors="replace")
    finally:
        free_c_buffer(ptr)
    return out


def scrub_pii_cy(str input_text, int max_scan_chars=200000) -> str:
    cdef bytes b_text = input_text.encode("utf-8", errors="replace")
    cdef char* c_res = cpp_scrub_pii(b_text, max_scan_chars)
    return _consume_c_string(c_res)


def scan_code_risks_cy(str code_text) -> list:
    cdef bytes b_code = code_text.encode("utf-8", errors="replace")
    cdef char* c_res = cpp_scan_code_risks(b_code)
    cdef str json_str = _consume_c_string(c_res)
    if not json_str:
        return []
    return json.loads(json_str)


def evaluate_payload_cy(
    str payload,
    str custom_rules_json="[]",
    bint is_dup=False,
    int hour_utc=0,
    bint json_syntax_invalid=False,
) -> dict:
    cdef bytes b_payload = payload.encode("utf-8", errors="replace")
    cdef bytes b_rules = custom_rules_json.encode("utf-8", errors="replace")
    cdef char* c_res = cpp_evaluate_payload(
        b_payload,
        b_rules,
        1 if is_dup else 0,
        hour_utc,
        1 if json_syntax_invalid else 0,
    )
    cdef str json_str = _consume_c_string(c_res)
    if not json_str:
        return {}
    return json.loads(json_str)
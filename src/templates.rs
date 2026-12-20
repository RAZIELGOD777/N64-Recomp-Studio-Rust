pub const UNIVERSAL_HOST_CPP: &str = include_str!("templates/universal_host.cpp.in");
pub const NATIVE_CMAKE: &str = include_str!("templates/CMakeLists.txt.in");
pub const LOOP_POLL_CPP: &str = include_str!("templates/loop_poll.cpp");
pub const TRACE_CPP: &str = include_str!("templates/trace.cpp");
pub const KMC_CPP: &str = include_str!("templates/kmc_helpers.cpp");
pub const RT_RS: &str = include_str!("templates/rt.rs.in");

pub const TRACE_H: &str = r#"#ifndef N64RS_TRACE_H
#define N64RS_TRACE_H
#ifdef __cplusplus
extern "C" {
#endif
void n64rs_trace_enter(const char* name);
void n64rs_trace_args(const char* name, const void* ctx);
void n64rs_trace_result(const char* name, const void* ctx);
void n64rs_trace_return(void);
#ifdef __cplusplus
}
#endif
#define TRACE_ENTRY() n64rs_trace_enter(__func__); n64rs_trace_args(__func__, ctx);
#define TRACE_RETURN() n64rs_trace_return(); n64rs_trace_result(__func__, ctx);
#endif
"#;

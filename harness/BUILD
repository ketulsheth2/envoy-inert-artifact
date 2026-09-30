load(
    "//bazel:envoy_build_system.bzl",
    "envoy_cc_test_library",
    "envoy_package",
)
load(
    "//test/extensions:extensions_build_system.bzl",
    "envoy_extension_cc_test",
)

licenses(["notice"])  # Apache 2

# This package is grafted into an Envoy source tree at test/extensions/inert/ rather than built
# out of tree. The location is not arbitrary: extension `:config` targets carry
# EXTENSION_CONFIG_VISIBILITY, whose `//:extension_config` package group lists
# `//test/extensions/...` but not `//test/...` generally. Grafting anywhere else produces
# "target //source/extensions/filters/http/ext_authz:config is not visible".
#
# For the same reason the tests use envoy_extension_cc_test rather than envoy_cc_test: only the
# former accepts extension_names, which is what grants access to those config targets.
envoy_package()

envoy_cc_test_library(
    name = "inertness_lib",
    srcs = [
        "inertness.cc",
        "inertness_test_base.cc",
    ],
    hdrs = [
        "inertness.h",
        "inertness_test_base.h",
    ],
    deps = [
        "//test/config:utility_lib",
        "//test/integration:http_protocol_integration_lib",
        "//test/test_common:utility_lib",
    ],
)

envoy_extension_cc_test(
    name = "jwt_authn_inertness_test",
    size = "large",
    srcs = ["jwt_authn_inertness_test.cc"],
    extension_names = ["envoy.filters.http.jwt_authn"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/jwt_authn:config",
        "//test/extensions/filters/http/jwt_authn:test_common_lib",
        "@envoy_api//envoy/extensions/filters/http/jwt_authn/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

# Fixes the requirement shape control planes generate and varies only protocol and IP version.
# Upstream's all_verifier_test.cc pins the semantics at the verifier level with mock header maps;
# this asks whether they survive a real codec, which is where F1 was hiding.
envoy_extension_cc_test(
    name = "jwt_generated_probe_test",
    size = "large",
    srcs = ["jwt_generated_probe_test.cc"],
    extension_names = ["envoy.filters.http.jwt_authn"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/jwt_authn:config",
        "//test/extensions/filters/http/jwt_authn:test_common_lib",
        "@envoy_api//envoy/extensions/filters/http/jwt_authn/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

envoy_extension_cc_test(
    name = "basic_auth_inertness_test",
    size = "large",
    srcs = ["basic_auth_inertness_test.cc"],
    extension_names = ["envoy.filters.http.basic_auth"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/basic_auth:config",
        "@envoy_api//envoy/extensions/filters/http/basic_auth/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

# Tests whether F10's protocol divergence generalises past jwt_authn: basic_auth has the same
# allow_missing semantics and the same literal-prefix extraction from the same header.
envoy_extension_cc_test(
    name = "basic_auth_protocol_probe_test",
    size = "large",
    srcs = ["basic_auth_protocol_probe_test.cc"],
    extension_names = ["envoy.filters.http.basic_auth"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/basic_auth:config",
        "@envoy_api//envoy/extensions/filters/http/basic_auth/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

envoy_extension_cc_test(
    name = "ext_authz_inertness_test",
    size = "large",
    srcs = ["ext_authz_inertness_test.cc"],
    extension_names = ["envoy.filters.http.ext_authz"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/ext_authz:config",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/ext_authz/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

# F1 showed the documented max_request_bytes precedence holds on HTTP/1.1 and not HTTP/2, using one
# oversized body. This sweeps the boundary to ask whether the effective limit itself differs by codec.
envoy_extension_cc_test(
    name = "ext_authz_boundary_probe_test",
    size = "large",
    srcs = ["ext_authz_boundary_probe_test.cc"],
    extension_names = ["envoy.filters.http.ext_authz"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/ext_authz:config",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/cluster/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/ext_authz/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

envoy_extension_cc_test(
    name = "ext_proc_inertness_test",
    size = "large",
    srcs = ["ext_proc_inertness_test.cc"],
    extension_names = ["envoy.filters.http.ext_proc"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/ext_proc:config",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/route/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/ext_proc/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

envoy_extension_cc_test(
    name = "ratelimit_inertness_test",
    size = "large",
    srcs = ["ratelimit_inertness_test.cc"],
    extension_names = ["envoy.filters.http.ratelimit"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/ratelimit:config",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/ratelimit/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
        "@envoy_api//envoy/type/v3:pkg_cc_proto",
    ],
)

envoy_extension_cc_test(
    name = "xds_convergence_test",
    size = "large",
    srcs = ["xds_convergence_test.cc"],
    extension_names = ["envoy.filters.http.ext_authz"],
    deps = [
        ":inertness_lib",
        "//source/extensions/filters/http/ext_authz:config",
        "//test/integration:http_integration_lib",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/cluster/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/http/ext_authz/v3:pkg_cc_proto",
        "@envoy_api//envoy/extensions/filters/network/http_connection_manager/v3:pkg_cc_proto",
    ],
)

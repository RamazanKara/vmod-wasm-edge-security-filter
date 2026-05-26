vcl 4.1;

import wasm;
import std;

backend default {
    .host = "127.0.0.1";
    .port = "8080";
}

sub vcl_init {
    wasm.load("edge", "/etc/varnish/wasm/edge_security_filter.wasm");
    wasm.set_epoch_deadline(100);
    wasm.set_memory_limit(8388608);

    # Required when auth.enabled=true.
    # wasm.set_allowed_upstreams("auth.internal:8080");
    wasm.set_http_call_limit(3);
    wasm.set_fail_mode("closed");
}

sub vcl_recv {
    # Production rule: strip user-supplied trust headers before setting them.
    unset req.http.X-Edge-Client-IP;
    unset req.http.X-Edge-Country-Code;

    # Replace these with values from your trusted ingress / GeoIP layer.
    set req.http.X-Edge-Client-IP = client.ip;
    if (req.http.X-Country-Code) {
        set req.http.X-Edge-Country-Code = req.http.X-Country-Code;
    }

    set req.http.X-Wasm-Action = wasm.proxy_wasm_on_request_configured(
        "edge",
        "",
        {"{
          "access":{
            "enabled":true,
            "allowed_methods":["GET","HEAD","POST"],
            "blocked_path_prefixes":["/internal"]
          },
          "rate_limit":{"enabled":true,"max_requests":100,"window_seconds":60},
          "bot":{"enabled":true,"patterns":["BadBot","Scraper"],"exempt_path_prefixes":["/health"]},
          "auth":{
            "enabled":false,
            "required":false,
            "service":"",
            "required_path_prefixes":["/account"]
          },
          "body":{"enabled":true,"max_request_bytes":1048576},
          "headers":{
            "enabled":true,
            "permissions_policy":"geolocation=()",
            "remove_server_header":false
          }
        }"}
    );

    if (req.http.X-Wasm-Action != "0") {
        return (synth(std.integer(req.http.X-Wasm-Action, 403), "Blocked"));
    }
}

sub vcl_deliver {
    set resp.http.X-Wasm-Edge = wasm.proxy_wasm_on_response_configured(
        "edge",
        "",
        {"{
          "headers":{
            "enabled":true,
            "permissions_policy":"geolocation=()",
            "remove_server_header":false
          }
        }"}
    );
}

#include <format>
#include <revet/htmx.hpp>
#include <revet/web.hpp>

#include "data.hpp"
#include "peer_group.hpp"

namespace {

auto render_page(const web::Request& req, std::string_view notice = {}, bool is_err = false) -> web::Response {
    const auto cfg = data::config();
    const auto map = data::labels(cfg);
    const auto rewrites = data::rewrite_entries();
    const auto upstreams = data::upstream_entries();
    const auto ustats = data::upstream_stats(cfg);
    const auto bypasses = data::bypass_entries();
    const auto forwards = data::forward_entries();

    html::Node forward_rows;
    for (const auto& f : forwards) {
        forward_rows.str +=
            html::tr{html::td{styles::mono, f.suffix}, html::td{styles::mono, styles::dim, f.upstream},
                     html::td{styles::colstate,
                              html::form{styles::out, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                                         html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                     html::attr.value("del_forward")},
                                         html::input{html::attr.type("hidden"), html::attr.name("suffix"),
                                                     html::attr.value(f.suffix)},
                                         html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    html::Node bypass_rows;
    for (const auto& b : bypasses) {
        bypass_rows.str +=
            html::tr{html::td{styles::mono, b},
                     html::td{styles::colstate,
                              html::form{
                                  styles::out, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                                  html::input{html::attr.type("hidden"), html::attr.name("action"),
                                              html::attr.value("del_bypass")},
                                  html::input{html::attr.type("hidden"), html::attr.name("cidr"), html::attr.value(b)},
                                  html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    html::Node upstream_rows;
    for (const auto& u : upstreams) {
        const auto it = ustats.find(u);
        const bool has = it != ustats.end() && it->second.sent > 0;
        const std::string win_pct = has ? std::format("{:.1f}%", 100.0 * static_cast<double>(it->second.wins) /
                                                                     static_cast<double>(it->second.sent))
                                        : std::string("—");
        const std::string hedge_pct = has ? std::format("{:.1f}%", 100.0 * static_cast<double>(it->second.hedges) /
                                                                       static_cast<double>(it->second.sent))
                                          : std::string("—");
        const std::string avg_ms =
            has && it->second.wins > 0 ? std::format("{:.1f} ms", it->second.rtt_avg_ms) : std::string("—");
        const std::string ewma_ms =
            has && it->second.rtt_ewma_ms > 0 ? std::format("{:.1f} ms", it->second.rtt_ewma_ms) : std::string("—");
        upstream_rows.str +=
            html::tr{html::td{styles::mono, u},
                     html::td{styles::mono, styles::dim, has ? std::to_string(it->second.sent) : std::string("0")},
                     html::td{styles::mono, win_pct},
                     html::td{styles::mono, styles::dim, hedge_pct},
                     html::td{styles::mono, avg_ms},
                     html::td{styles::mono, styles::dim, ewma_ms},
                     html::td{styles::colstate,
                              html::form{
                                  styles::out, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                                  html::input{html::attr.type("hidden"), html::attr.name("action"),
                                              html::attr.value("del_upstream")},
                                  html::input{html::attr.type("hidden"), html::attr.name("addr"), html::attr.value(u)},
                                  html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    html::Node rewrite_rows;
    for (const auto& r : rewrites) {
        rewrite_rows.str +=
            html::tr{html::td{styles::mono, r.name}, html::td{styles::mono, styles::dim, r.ip},
                     html::td{styles::colstate,
                              html::form{styles::out, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                                         html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                     html::attr.value("del_rewrite")},
                                         html::input{html::attr.type("hidden"), html::attr.name("name"),
                                                     html::attr.value(r.name)},
                                         html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    html::Node label_rows;
    for (const auto& [ip, name] : map) {
        label_rows.str +=
            html::tr{
                html::td{styles::mono, ip}, html::td{name},
                html::td{styles::colstate,
                         html::form{styles::out, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                                    html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                html::attr.value("del_label")},
                                    html::input{html::attr.type("hidden"), html::attr.name("ip"), html::attr.value(ip)},
                                    html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    const auto pause_btn = [&](std::string_view secs, std::string_view label, bool primary_btn = false) -> html::Node {
        return html::form{
            styles::out, html::attr("style", "display:inline-block"), htmx::attr::post(urls::pause),
            html::input{html::attr.type("hidden"), html::attr.name("seconds"), html::attr.value(secs)},
            html::button{primary_btn ? styles::primary : styles::btn,
                         html::attr("style", primary_btn ? "" : "padding:8px 12px;border:1px solid var(--rule)"),
                         html::attr.type("submit"), label}};
    };
    const std::int64_t p_until = data::paused_until(cfg);
    const bool is_paused = p_until != 0;
    const std::string p_state = p_until == -1 ? "PAUSED · INDEFINITE" : (is_paused ? "PAUSED" : "ACTIVE");

    const html::Node msg =
        notice.empty() ? html::Node{} : html::span{is_err ? styles::taghit : styles::dim, styles::mono, notice};
    return layout(
        req, "Config",
        html::div{
            html::div{styles::toolbar, html::h1{styles::title, "Config"}, msg},
            html::section{
                styles::plot,
                html::div{styles::plothead, html::h2{"Blocking"},
                          html::span{is_paused ? styles::taghit : styles::plotsub, styles::mono, p_state}},
                html::p{styles::splitnote,
                        is_paused
                            ? "Ad and tracker filtering is currently bypassed; rewrites and caching remain active."
                            : "Toggle filtering on or off, or pause temporarily."},
                html::div{
                    html::attr("style", "display:flex;flex-wrap:wrap;align-items:center;gap:8px"),
                    is_paused ? pause_btn("0", "Resume blocking", true) : pause_btn("-1", "Turn off", true),
                    is_paused ? html::Node{} : pause_btn("60", "1m"), is_paused ? html::Node{} : pause_btn("300", "5m"),
                    is_paused ? html::Node{} : pause_btn("900", "15m"),
                    is_paused ? html::Node{} : pause_btn("1800", "30m"),
                    is_paused ? html::Node{} : pause_btn("3600", "1h"),
                    is_paused ? html::Node{} : pause_btn("14400", "4h"),
                    is_paused ? html::Node{} : pause_btn("86400", "24h"),
                    is_paused
                        ? html::Node{}
                        : html::form{styles::out,
                                     html::attr("style",
                                                "display:inline-flex;align-items:center;gap:6px;margin-left:4px"),
                                     htmx::attr::post(urls::pause),
                                     html::input{
                                         html::attr.type("number"), html::attr.name("minutes"), html::attr("min", "1"),
                                         html::attr("max", "10080"), html::attr.placeholder("min"),
                                         html::attr("style",
                                                    "width:64px;padding:7px 8px;font:400 12px/1 var(--mono);"
                                                    "color:var(--ink);background:var(--wash);"
                                                    "border:1px solid var(--rule);border-radius:0;outline:none")},
                                     html::button{styles::btn,
                                                  html::attr("style", "padding:8px 12px;border:1px solid var(--rule)"),
                                                  html::attr.type("submit"), "Pause"}}}},
            html::div{
                styles::split,
                html::section{
                    styles::splitcol,
                    html::div{styles::plothead, html::h2{"Local DNS rewrites"},
                              html::span{styles::plotsub, std::to_string(rewrites.size())}},
                    html::p{styles::splitnote, "Map hostnames or *.wildcards to IPs or CNAME targets."},
                    html::form{styles::inlineform, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                               html::input{html::attr.type("hidden"), html::attr.name("action"),
                                           html::attr.value("add_rewrite")},
                               html::search_input{html::attr.name("name"), html::attr.placeholder("*.example.local"),
                                                  html::attr.autocomplete("off"), html::attr("aria-label", "Hostname")},
                               html::search_input{html::attr.name("ip"), html::attr.placeholder("IP or target.local"),
                                                  html::attr.autocomplete("off"),
                                                  html::attr("aria-label", "IP address or target hostname")},
                               html::button{styles::primary, html::attr.type("submit"), "Add"}},
                    rewrites.empty()
                        ? html::Node{html::p{styles::empty, "No rewrites configured."}}
                        : html::Node{html::table{styles::lists,
                                                 html::thead{html::tr{html::th{"Name"}, html::th{"IP / CNAME"},
                                                                      html::th{styles::colstate, ""}}},
                                                 html::tbody{std::move(rewrite_rows)}}}},
                html::section{
                    styles::splitcol,
                    html::div{styles::plothead, html::h2{"Client labels"},
                              html::span{styles::plotsub, std::to_string(map.size())}},
                    html::p{styles::splitnote, "Friendly device names shown in Overview and Query log."},
                    html::form{styles::inlineform, htmx::attr::post(urls::config), htmx::attr::target(ui_ids::page),
                               html::input{html::attr.type("hidden"), html::attr.name("action"),
                                           html::attr.value("add_label")},
                               html::search_input{html::attr.name("ip"), html::attr.placeholder("192.0.2.10"),
                                                  html::attr.autocomplete("off"),
                                                  html::attr("aria-label", "IP address")},
                               html::search_input{html::attr.name("label"), html::attr.placeholder("device name"),
                                                  html::attr.autocomplete("off"), html::attr("aria-label", "Label")},
                               html::button{styles::primary, html::attr.type("submit"), "Add"}},
                    map.empty() ? html::Node{html::p{styles::empty, "No client labels yet."}}
                                : html::Node{html::table{styles::lists,
                                                         html::thead{html::tr{html::th{"IP"}, html::th{"Label"},
                                                                              html::th{styles::colstate, ""}}},
                                                         html::tbody{std::move(label_rows)}}}}},
            html::section{
                styles::plot,
                html::div{styles::plothead, html::h2{"Upstreams"},
                          html::span{styles::plotsub, std::to_string(upstreams.size())}},
                html::p{styles::splitnote, "Recursive resolvers raced on cache misses (IP or IP:port)."},
                html::form{
                    styles::inlineform, html::attr("style", "max-width:460px"), htmx::attr::post(urls::config),
                    htmx::attr::target(ui_ids::page),
                    html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("add_upstream")},
                    html::search_input{html::attr.name("addr"), html::attr.placeholder("1.0.0.1 or 192.0.2.1:53"),
                                       html::attr.autocomplete("off"), html::attr("aria-label", "Upstream address")},
                    html::button{styles::primary, html::attr.type("submit"), "Add"}},
                upstreams.empty()
                    ? html::Node{html::p{styles::empty, "No upstreams configured."}}
                    : html::Node{html::div{
                          styles::tablewrap,
                          html::table{styles::lists,
                                      html::thead{html::tr{html::th{"Address"}, html::th{"Sent"}, html::th{"Win"},
                                                           html::th{"Hedge"}, html::th{"Avg RTT"}, html::th{"EWMA"},
                                                           html::th{styles::colstate, ""}}},
                                      html::tbody{std::move(upstream_rows)}}}}},
            html::section{
                styles::plot,
                html::div{styles::plothead, html::h2{"Per-client bypass"},
                          html::span{styles::plotsub, std::to_string(bypasses.size())}},
                html::p{styles::splitnote, "IPs or CIDRs that skip ad/tracker filtering (rewrites still apply)."},
                html::form{
                    styles::inlineform, html::attr("style", "max-width:460px"), htmx::attr::post(urls::config),
                    htmx::attr::target(ui_ids::page),
                    html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("add_bypass")},
                    html::search_input{html::attr.name("cidr"), html::attr.placeholder("192.0.2.50 or 192.0.2.0/24"),
                                       html::attr.autocomplete("off"), html::attr("aria-label", "IP or CIDR")},
                    html::button{styles::primary, html::attr.type("submit"), "Add"}},
                bypasses.empty() ? html::Node{html::p{styles::empty, "No bypass rules."}}
                                 : html::Node{html::table{
                                       styles::lists, html::attr("style", "max-width:460px"),
                                       html::thead{html::tr{html::th{"IP / CIDR"}, html::th{styles::colstate, ""}}},
                                       html::tbody{std::move(bypass_rows)}}}},
            html::section{
                styles::plot,
                html::div{styles::plothead, html::h2{"Conditional forwarding"},
                          html::span{styles::plotsub, std::to_string(forwards.size())}},
                html::p{styles::splitnote,
                        "Route specific domain suffixes (e.g. local, 1.168.192.in-addr.arpa) to a router or LAN DNS."},
                html::form{
                    styles::inlineform, html::attr("style", "max-width:560px"), htmx::attr::post(urls::config),
                    htmx::attr::target(ui_ids::page),
                    html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("add_forward")},
                    html::search_input{html::attr.name("suffix"), html::attr.placeholder("local"),
                                       html::attr.autocomplete("off"), html::attr("aria-label", "Domain suffix")},
                    html::search_input{html::attr.name("upstream"), html::attr.placeholder("192.168.1.1"),
                                       html::attr.autocomplete("off"),
                                       html::attr("aria-label", "Upstream IP or IP:port")},
                    html::button{styles::primary, html::attr.type("submit"), "Add"}},
                forwards.empty() ? html::Node{html::p{styles::empty, "No conditional forward rules."}}
                                 : html::Node{html::table{styles::lists, html::attr("style", "max-width:560px"),
                                                          html::thead{html::tr{html::th{"Suffix"}, html::th{"Upstream"},
                                                                               html::th{styles::colstate, ""}}},
                                                          html::tbody{std::move(forward_rows)}}}}});
}

} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    return render_page(req);
}

static auto render_post(const web::Request& req) -> web::Response {
    const auto cfg = data::config();
    const std::string action = req.form.get("action");
    const auto sync_if = [&](bool ok) {
        if (ok) {
            peer_group::notify_config_changed(data::config());
        }
        return ok;
    };
    if (action == "add_label") {
        const std::string ip = req.form.get("ip");
        const std::string label = req.form.get("label");
        const bool ok = sync_if(!label.empty() && data::set_label(cfg, ip, label));
        return render_page(req, ok ? "Saved label." : "Invalid IP or label.", !ok);
    }
    if (action == "del_label") {
        const bool ok = sync_if(data::set_label(cfg, req.form.get("ip"), ""));
        return render_page(req, ok ? "Removed label." : "Remove failed.", !ok);
    }
    if (action == "add_rewrite") {
        const bool ok = sync_if(data::add_rewrite(req.form.get("name"), req.form.get("ip")));
        return render_page(req, ok ? "Saved rewrite (restart DNS to apply)." : "Invalid name or IP.", !ok);
    }
    if (action == "del_rewrite") {
        const bool ok = sync_if(data::remove_rewrite(req.form.get("name")));
        return render_page(req, ok ? "Removed rewrite (restart DNS to apply)." : "Remove failed.", !ok);
    }
    if (action == "add_upstream") {
        const bool ok = sync_if(data::add_upstream(req.form.get("addr")));
        return render_page(req, ok ? "Added upstream (restart DNS to apply)." : "Invalid or duplicate upstream.", !ok);
    }
    if (action == "del_upstream") {
        const bool ok = sync_if(data::remove_upstream(req.form.get("addr")));
        return render_page(req, ok ? "Removed upstream (restart DNS to apply)." : "Cannot remove last upstream.", !ok);
    }
    if (action == "add_bypass") {
        const bool ok = sync_if(data::add_bypass(req.form.get("cidr")));
        return render_page(req, ok ? "Added bypass (restart DNS to apply)." : "Invalid or duplicate IP/CIDR.", !ok);
    }
    if (action == "del_bypass") {
        const bool ok = sync_if(data::remove_bypass(req.form.get("cidr")));
        return render_page(req, ok ? "Removed bypass (restart DNS to apply)." : "Remove failed.", !ok);
    }
    if (action == "add_forward") {
        const bool ok = sync_if(data::add_forward(req.form.get("suffix"), req.form.get("upstream")));
        return render_page(req, ok ? "Saved forward rule (restart DNS to apply)." : "Invalid suffix or upstream.", !ok);
    }
    if (action == "del_forward") {
        const bool ok = sync_if(data::remove_forward(req.form.get("suffix")));
        return render_page(req, ok ? "Removed forward rule (restart DNS to apply)." : "Remove failed.", !ok);
    }
    return render_page(req, "Unknown action.", true);
}

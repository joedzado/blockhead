#include "styles.hpp"

#include "routes.hpp"

#include <format>
#include <revet/csrf.hpp>
#include <revet/htmx.hpp>
#include <revet/web.hpp>

#include "components.hpp"
#include "data.hpp"
#include "peer_group.hpp"
#include "scripts.hpp"

namespace {

auto link(std::string_view href, std::string_view name, std::string_view active) -> html::Node {
    return html::a{html::attr.href(href), active == name ? html::Node{styles::on} : html::Node{},
                   active == name ? html::attr("aria-current", "page") : html::Node{}, name};
}

auto peer_banner(const blockhead::Config& cfg, bool oob = false) -> html::Node {
    const auto discovered = peer_group::discovered_peers(cfg);
    html::Node body;
    if (!discovered.empty()) {
        const auto& first = discovered.front();
        const std::string text =
            discovered.size() == 1
                ? std::format("{} ({}) wants to join · Code {}", first.name, first.dns_addr, first.fingerprint)
                : std::format("{} peers requesting to join ({}, …)", discovered.size(), first.name);
        body = html::a{styles::alertbar, html::attr.href(urls::peers),
                       html::div{styles::alertin, html::span{html::b{"JOIN REQUEST · "}, text}, html::b{"REVIEW →"}}};
    }
    return html::div{html::attr.id("peer-alert"), oob ? html::attr("hx-swap-oob", "outerHTML") : html::Node{},
                     std::move(body)};
}

} // namespace

// A page under the shared header. A swap into the content gets only the content + OOB peer alert.
[[revet::export]]
web::Response layout(const web::Request& req, std::string_view active, html::Node inner) {
    web::Response resp;
    const auto cfg = data::config();
    if (htmx::is_request(req) && !htmx::is_boosted(req) && !req.headers.has("hx-history-restore-request")) {
        html::Node out;
        out.str = std::move(inner.str);
        out.str += peer_banner(cfg, true).str;
        resp = web::to_response(std::move(out));
    } else {
        const bool up = data::running(cfg);
        const bool paused = data::paused_until(cfg) != 0;
        const bool proxy_auth = peer_group::proxy_auth_mode();
        const std::string csrf = web::csrf::token_from(req);
        resp = web::to_response(html::html_doc{
            html::lang("en"),
            html::head{
                html::meta{html::attr.charset("utf-8")},
                html::meta{html::attr.name("viewport"), html::attr.content("width=device-width,initial-scale=1")},
                html::title{std::string(active) + " · Blockhead"},
                html::link{html::attr.rel("icon"), html::attr.href("data:,")}, html::collect_styles(),
                htmx::script_tag()},
            html::body{
                htmx::attr::boost(), web::csrf::htmx_headers(req), html::attr("data-csrf", csrf),
                html::div{
                    styles::bar,
                    html::header{
                        styles::head, html::a{styles::brand, html::attr.href(urls::index), brand_mark(), "Blockhead"},
                        html::nav{styles::nav, link(urls::index, "Overview", active), link(urls::log, "Log", active),
                                  link(urls::lists, "Lists", active), link(urls::peers, "Peers", active),
                                  link(urls::config, "Config", active)},
                        html::div{
                            styles::headright,
                            html::form{styles::out, htmx::attr::post(urls::pause),
                                       html::input{html::attr.type("hidden"), html::attr.name("seconds"),
                                                   html::attr.value(paused ? "0" : "900")},
                                       html::button{
                                           styles::btn, paused ? styles::taghit : html::Node{},
                                           html::attr.type("submit"),
                                           html::attr.title(paused ? "Blocking paused — click to resume"
                                                                   : "Pause blocking for 15m (use Config for on/off)"),
                                           paused ? "PAUSED · RESUME" : "PAUSE 15M"}},
                            html::span{styles::status,
                                       html::span{styles::sq, up ? html::Node{} : html::Node{styles::sqdown}},
                                       up ? "UP" : "DOWN"},
                            html::form{styles::out, html::attr.post(),
                                       html::attr.action(proxy_auth ? peer_group::proxy_logout_url() : "/logout"),
                                       html::attr("hx-boost", "false"),
                                       proxy_auth ? html::Node{} : web::csrf::field(req),
                                       html::button{styles::btn, html::attr.type("submit"), "Sign out"}}}}},
                peer_banner(cfg), html::main_el{styles::page, ui_ids::page, std::move(inner)},
                scripts::passkey_tag()}});
    }
    // One address, two forms: a cache must not hand the short one to a full load.
    resp.headers["Vary"] = "HX-Request, HX-Target";
    return resp;
}

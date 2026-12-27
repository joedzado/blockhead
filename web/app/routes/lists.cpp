#include <algorithm>
#include <format>
#include <map>
#include <revet/htmx.hpp>
#include <revet/web.hpp>

#include "data.hpp"
#include "peer_group.hpp"

namespace {

auto age(std::uint64_t seconds) -> std::string {
    if (seconds < 120) {
        return "just now";
    }
    if (seconds < 2 * 3600) {
        return std::format("{}m ago", seconds / 60);
    }
    if (seconds < 2 * 86400) {
        return std::format("{}h ago", seconds / 3600);
    }
    return std::format("{}d ago", seconds / 86400);
}

auto source_title(std::string_view source) -> std::string_view {
    if (const auto pos = source.rfind('/'); pos != std::string_view::npos && pos + 1 < source.size()) {
        return source.substr(pos + 1);
    }
    return source;
}

auto row_action(std::string_view action, std::string_view source, std::string_view label) -> html::Node {
    return html::form{styles::out,
                      html::attr("style", "display:inline-block;margin-left:10px"),
                      htmx::attr::post(urls::lists),
                      htmx::attr::target(ui_ids::page),
                      html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value(action)},
                      html::input{html::attr.type("hidden"), html::attr.name("source"), html::attr.value(source)},
                      html::button{styles::btn, html::attr.type("submit"), label}};
}

// `asked`: an update was just asked for, so look again shortly for the new copies.
auto page(const web::Request& req, bool asked, std::string_view notice = {}, bool is_err = false) -> web::Response {
    const auto config = data::config();
    const auto entries = data::list_entries();
    std::map<std::string, data::List> stats_by_src;
    for (const auto& info : data::lists(config)) {
        stats_by_src[info.source] = info;
    }
    std::size_t total_rules = 0;
    std::size_t active_lists = 0;
    std::size_t max_rules = 1;
    for (const auto& entry : entries) {
        if (!entry.enabled) {
            continue;
        }
        if (const auto it = stats_by_src.find(entry.source); it != stats_by_src.end() && it->second.present) {
            ++active_lists;
            total_rules += it->second.rules;
            max_rules = std::max(max_rules, it->second.rules);
        }
    }
    html::Node rows;
    std::size_t n = 0;
    for (const auto& entry : entries) {
        const auto it = stats_by_src.find(entry.source);
        const bool present = it != stats_by_src.end() && it->second.present;
        const std::size_t rules = present ? it->second.rules : 0;
        const std::uint64_t age_s = present ? it->second.age_s : 0;
        const double width =
            present && entry.enabled ? 100.0 * static_cast<double>(rules) / static_cast<double>(max_rules) : 0.0;
        const html::Node rules_cell =
            present && entry.enabled
                ? html::td{styles::colrules, html::span{grouped(rules)},
                           html::div{styles::rbar, html::div{styles::rbarfill,
                                                             html::attr("style", std::format("width:{:.1f}%", width))}}}
                : html::td{styles::colrules, html::span{styles::dim, "—"}};
        const html::Node state_cell =
            html::td{styles::colstate,
                     html::attr("style", "width:11em"),
                     entry.enabled ? (present ? styles::tagok : styles::taghit) : styles::tagdim,
                     entry.enabled ? (present ? "ON" : "MISSING") : "OFF",
                     row_action("toggle", entry.source, entry.enabled ? "OFF" : "ON"),
                     row_action("remove", entry.source, "DEL")};
        rows.str +=
            html::tr{html::td{styles::colidx, std::format("{:02}", ++n)},
                     html::td{html::attr.title(entry.source), html::span{styles::srcname, source_title(entry.source)},
                              html::span{styles::srcurl, entry.source}},
                     rules_cell, html::td{styles::colage, present && entry.enabled ? age(age_s) : std::string("—")},
                     state_cell}
                .str;
    }
    const bool running = data::running(config);
    const html::Node msg =
        notice.empty() ? html::Node{} : html::span{is_err ? styles::taghit : styles::dim, styles::mono, notice};
    return layout(
        req, "Lists",
        html::div{
            asked ? htmx::attr::get(urls::lists) : html::Node{},
            asked ? htmx::attr::trigger("load delay:4s") : html::Node{},
            asked ? htmx::attr::target(ui_ids::page) : html::Node{},
            html::div{styles::toolbar, html::h1{styles::title, "Blocklists"},
                      html::div{styles::toolright, msg,
                                html::form{styles::out, htmx::attr::post(urls::lists), htmx::attr::target(ui_ids::page),
                                           html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                       html::attr.value("update")},
                                           html::button{styles::primary, html::attr.type("submit"),
                                                        running && !asked ? html::Node{} : html::attr("disabled", ""),
                                                        asked     ? "Updating…"
                                                        : running ? "Update"
                                                                  : "Offline"}}}},
            html::div{styles::liststats,
                      html::div{styles::stat, html::span{styles::statlabel, "Active"},
                                html::b{std::format("{}/{}", active_lists, entries.size())},
                                html::span{styles::statnote, "enabled in config"}},
                      html::div{styles::stat, html::span{styles::statlabel, "Rules"}, html::b{grouped(total_rules)},
                                html::span{styles::statnote, "compiled"}},
                      html::div{styles::stat, html::span{styles::statlabel, "Server"}, html::b{running ? "UP" : "DOWN"},
                                html::span{styles::statnote, running ? "sighup ready" : "no pid"}}},
            html::form{styles::find, htmx::attr::post(urls::lists), htmx::attr::target(ui_ids::page),
                       html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("add")},
                       html::search_input{html::attr.name("source"),
                                          html::attr.placeholder("https://example.com/list.txt or /path"),
                                          html::attr.autocomplete("off"), html::attr("aria-label", "List URL or path")},
                       html::button{styles::primary, html::attr.type("submit"), "Add list"}},
            n == 0
                ? html::Node{html::p{styles::dim, "No lists."}}
                : html::Node{html::div{
                      styles::tablewrap,
                      html::table{
                          styles::lists,
                          html::thead{html::tr{html::th{styles::colidx, "#"}, html::th{"Source"},
                                               html::th{styles::colrules, "Rules"}, html::th{styles::colage, "Updated"},
                                               html::th{styles::colstate, html::attr("style", "width:11em"), "St"}}},
                          html::tbody{rows}}}}});
}

} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    return page(req, false);
}

static auto render_post(const web::Request& req) -> web::Response {
    const std::string action = req.form.get("action");
    const std::string source = req.form.get("source");
    if (action == "add") {
        const bool ok = data::add_list(source);
        if (ok) {
            peer_group::notify_config_changed(data::config());
        }
        return page(req, false, ok ? "Added (restart DNS to load new list)." : "Invalid or duplicate list.", !ok);
    }
    if (action == "toggle") {
        const bool ok = data::toggle_list(source);
        if (ok) {
            peer_group::notify_config_changed(data::config());
        }
        return page(req, false, ok ? "Toggled (restart DNS to apply)." : "Toggle failed.", !ok);
    }
    if (action == "remove") {
        const bool ok = data::remove_list(source);
        if (ok) {
            peer_group::notify_config_changed(data::config());
        }
        return page(req, false, ok ? "Removed (restart DNS to apply)." : "Remove failed.", !ok);
    }
    return page(req, data::update_lists(data::config()));
}

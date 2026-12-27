#include <algorithm>
#include <cctype>
#include <ctime>
#include <format>
#include <revet/htmx.hpp>
#include <revet/sanitize.hpp>
#include <revet/web.hpp>

#include "blockhead/logview.hpp"
#include "data.hpp"
#include "peer_group.hpp"

namespace {

constexpr std::size_t k_rows = 200;
constexpr std::size_t k_scan = 1000;

struct Refresh {
    unsigned seconds;
    std::string_view key;
    std::string_view label;
};
constexpr Refresh k_refreshes[] = {
    {0, "off", "off"}, {2, "2", "2s"}, {5, "5", "5s"}, {15, "15", "15s"}, {60, "60", "60s"}};

auto refresh_for(std::string_view key) -> const Refresh& {
    const auto* it = std::ranges::find(k_refreshes, key, &Refresh::key);
    return it == std::end(k_refreshes) ? k_refreshes[1] : *it;
}

auto log_href(std::string_view q, bool blocked, const Refresh& ref) -> std::string {
    std::string out(urls::log);
    bool first = true;
    const auto add = [&](std::string_view k, std::string_view v) {
        out += first ? '?' : '&';
        first = false;
        out += k;
        out += '=';
        out += v;
    };
    if (!q.empty()) {
        add("q", sanitize::url_encode(q));
    }
    if (blocked) {
        add("blocked", "1");
    }
    if (ref.seconds != k_refreshes[1].seconds) {
        add("refresh", ref.key);
    }
    return out;
}

auto refresh_chips(std::string_view q, bool blocked, const Refresh& now) -> html::Node {
    html::Node out;
    for (const Refresh& rf : k_refreshes) {
        const std::string href = log_href(q, blocked, rf);
        out.str += html::a{html::attr.href(href),
                           htmx::attr::get(href),
                           htmx::attr::target(ui_ids::page),
                           htmx::attr::push_url("true"),
                           rf.seconds == now.seconds ? html::Node{styles::on} : html::Node{},
                           rf.label}
                       .str;
    }
    return html::div{styles::chips, out};
}

auto when(std::uint64_t at, std::uint64_t now) -> std::string {
    const auto t = static_cast<std::time_t>(at);
    std::tm tm{};
    localtime_r(&t, &tm);
    char out[32] = {};
    std::strftime(out, sizeof(out), now - at < 20 * 3600 ? "%H:%M:%S" : "%b %-d %H:%M", &tm);
    return out;
}

auto lower(std::string_view s) -> std::string {
    std::string out(s);
    std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

auto status_code(blockhead::Result result) -> std::string_view {
    using blockhead::Result;
    switch (result) {
        case Result::blocked:
            return "BLK";
        case Result::cached:
            return "HIT";
        case Result::rewritten:
            return "RWR";
        case Result::local:
            return "LOC";
        case Result::refused:
            return "REF";
        case Result::failed:
            return "ERR";
        case Result::answered:
            break;
    }
    return "UP";
}

auto status_word(blockhead::Result result) -> std::string_view {
    using blockhead::Result;
    switch (result) {
        case Result::blocked:
            return "blocked";
        case Result::cached:
            return "cached";
        case Result::rewritten:
            return "rewritten";
        case Result::local:
            return "local";
        case Result::refused:
            return "refused";
        case Result::failed:
            return "failed";
        case Result::answered:
            break;
    }
    return "upstream";
}

auto tag(blockhead::Result result) -> html::Node {
    using blockhead::Result;
    const html::Node cls = (result == Result::blocked || result == Result::refused || result == Result::failed)
                               ? styles::taghit
                               : (result == Result::cached ? styles::tagok : styles::tagdim);
    return html::td{styles::colstatus, cls, status_code(result)};
}

auto upstream_ms(const blockhead::LogRow& row) -> double {
    if ((row.result != blockhead::Result::answered && row.result != blockhead::Result::failed) || row.note.empty()) {
        return -1.0;
    }
    char* end = nullptr;
    const double ms = std::strtod(row.note.c_str(), &end);
    return (end != row.note.c_str() && std::string_view(end).starts_with(" ms")) ? ms : -1.0;
}

auto is_slow(const blockhead::LogRow& row) -> bool {
    return upstream_ms(row) >= 100.0;
}

auto is_fast(const blockhead::LogRow& row) -> bool {
    const double ms = upstream_ms(row);
    return ms >= 0.0 && ms <= 5.0;
}

auto is_nxdomain(const blockhead::LogRow& row) -> bool {
    return row.note.contains("no such name");
}

auto matches(const blockhead::LogRow& row, std::string_view friendly, const std::string& needle) -> bool {
    if (needle.empty()) {
        return true;
    }
    return lower(row.name).contains(needle) || lower(row.client).contains(needle) || lower(friendly).contains(needle) ||
           lower(row.type).contains(needle) || lower(status_code(row.result)).contains(needle) ||
           lower(status_word(row.result)).contains(needle) || lower(row.note).contains(needle) ||
           (row.via_vip ? std::string_view("vip").contains(needle) : std::string_view("direct").contains(needle)) ||
           (is_slow(row) && std::string_view("slow").contains(needle)) ||
           (is_fast(row) && std::string_view("fast").contains(needle)) ||
           (is_nxdomain(row) && std::string_view("nxdomain").contains(needle));
}

auto nugget(std::string_view label, const html::Node& tone) -> html::Node {
    return html::span{styles::nugget, tone, label};
}

auto row_rule_btn(std::string_view domain, bool blocked) -> html::Node {
    return html::form{styles::out,
                      htmx::attr::post(urls::log),
                      htmx::attr::target(ui_ids::page),
                      html::input{html::attr.type("hidden"), html::attr.name("action"),
                                  html::attr.value(blocked ? "allow" : "block")},
                      html::input{html::attr.type("hidden"), html::attr.name("domain"), html::attr.value(domain)},
                      html::button{styles::btnact, blocked ? styles::btnallow : html::Node{}, html::attr.type("submit"),
                                   blocked ? "ALLOW" : "BLOCK"}};
}

auto build_rows(const std::string& path, const std::string& needle, bool blocked_only,
                const std::map<std::string, std::string>& labels, std::size_t& count_out) -> html::Node {
    std::vector<blockhead::LogRow> found;
    if (path.empty() || !blockhead::read_log(path, {.limit = k_scan, .blocked_only = blocked_only}, found)) {
        count_out = 0;
        return html::tr{html::td{html::attr("colspan", "8"), styles::dim, "No query log."}};
    }
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const std::string q_low = lower(needle);
    html::Node out;
    count_out = 0;
    for (const auto& row : found) {
        const std::string_view friendly = data::label_for(labels, row.client);
        if (!matches(row, friendly, q_low)) {
            continue;
        }
        const std::string client_href = std::format("{}?q={}", urls::log, sanitize::url_encode(row.client));
        const std::string name_href = std::format("{}?q={}", urls::log, sanitize::url_encode(row.name));
        const std::string_view shown_client = friendly.empty() ? std::string_view(row.client) : friendly;
        const bool is_blk = row.result == blockhead::Result::blocked;
        out.str +=
            html::tr{
                is_blk ? html::Node{styles::blocked} : html::Node{},
                html::td{styles::coltime, when(row.time, now)},
                html::td{styles::colclient, html::attr.title(row.client),
                         html::a{html::attr.href(client_href), shown_client}},
                html::td{styles::colvia,
                         row.via_vip
                             ? html::Node{html::span{styles::viatag, styles::viavip, "VIP"}}
                             : html::Node{html::span{styles::viatag, styles::viadirect, "DIRECT"}}},
                html::td{styles::coltype, row.type},
                tag(row.result),
                html::td{styles::colname, html::attr.title(row.name), html::a{html::attr.href(name_href), row.name}},
                html::td{styles::colnote, is_slow(row) ? html::Node{styles::slow} : html::Node{},
                         html::attr.title(row.note),
                         is_slow(row) ? nugget("SLOW", styles::nuggetwarn)
                                      : (is_fast(row) ? nugget("FAST", styles::nuggetok) : html::Node{}),
                         row.note},
                html::td{styles::colact, row_rule_btn(row.name, is_blk)}}
                .str;
        if (++count_out >= k_rows) {
            break;
        }
    }
    if (count_out == 0) {
        return html::tr{html::td{html::attr("colspan", "8"), styles::dim, "No matches."}};
    }
    return out;
}

auto count_label(std::size_t n) -> std::string {
    return n >= k_rows ? std::format("{} MAX", k_rows) : std::format("{} {}", n, n == 1 ? "ROW" : "ROWS");
}

auto render_page(const web::Request& req, std::string_view notice = {}, bool is_err = false) -> web::Response {
    std::string q = req.query.get("q");
    if (q.empty()) {
        q = req.query.get("client");
    }
    const bool blocked = req.query.is("blocked", "1");
    const Refresh& refresh = refresh_for(req.query.get_view("refresh"));
    const auto config = data::config();
    const auto client_labels = data::labels(config);
    std::size_t matched = 0;
    html::Node body = build_rows(config.log_path, q, blocked, client_labels, matched);

    // Typing and polling swap only the rows, so the input keeps focus; OOB updates the match counter.
    if (htmx::get_target(req) == "rows" && notice.empty()) {
        html::Node out;
        out.str = std::move(body.str);
        out.str +=
            html::span{ui_ids::found, styles::findmeta, html::attr("hx-swap-oob", "true"), count_label(matched)}.str;
        auto resp = web::to_response(std::move(out));
        resp.headers["Vary"] = "HX-Request, HX-Target";
        return resp;
    }
    const html::Node check =
        blocked
            ? html::Node{html::input{html::attr.type("checkbox"), html::attr.name("blocked"), html::attr.value("1"),
                                     html::attr.checked()}}
            : html::Node{html::input{html::attr.type("checkbox"), html::attr.name("blocked"), html::attr.value("1")}};
    const html::Node msg =
        notice.empty() ? html::Node{} : html::span{is_err ? styles::taghit : styles::dim, styles::mono, notice};
    const std::string trigger =
        refresh.seconds > 0 ? std::format("input changed delay:150ms, change, submit, every {}s", refresh.seconds)
                            : std::string("input changed delay:150ms, change, submit");
    const html::Node ref_input = refresh.seconds != k_refreshes[1].seconds
                                     ? html::Node{html::input{html::attr.type("hidden"), html::attr.name("refresh"),
                                                              html::attr.value(refresh.key)}}
                                     : html::Node{};
    return layout(
        req, "Log",
        html::div{
            html::div{styles::toolbar, html::h1{styles::title, "Query log"},
                      html::div{styles::toolright, msg, refresh_chips(q, blocked, refresh)}},
            html::form{styles::find, html::attr.action(urls::log), html::attr("role", "search"),
                       htmx::attr::get(urls::log), htmx::attr::target(ui_ids::rows), htmx::attr::trigger(trigger),
                       htmx::attr::replace_url("true"), ref_input,
                       html::search_input{html::attr.name("q"),
                                          html::attr.placeholder("Search domain, client, type, status, detail…"),
                                          html::attr.value(q), html::attr.autocomplete("off"),
                                          html::attr("aria-label", "Search query log")},
                       html::label{styles::toggle, check, "Blocked only"},
                       html::span{ui_ids::found, styles::findmeta, count_label(matched)}},
            html::div{styles::tablewrap,
                      html::table{styles::log,
                                  html::thead{html::tr{
                                      html::th{styles::coltime, "Time"}, html::th{styles::colclient, "Client"},
                                      html::th{styles::colvia, "Via"},
                                      html::th{styles::coltype, "Type"}, html::th{styles::colstatus, "St"},
                                      html::th{styles::colname, "Domain"}, html::th{styles::colnote, "Detail"},
                                      html::th{styles::colact, ""}}},
                                  html::tbody{ui_ids::rows, std::move(body)}}}});
}

} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    return render_page(req);
}

static auto render_post(const web::Request& req) -> web::Response {
    const std::string action = req.form.get("action");
    const std::string domain = req.form.get("domain");
    if (action == "allow" || action == "block") {
        const bool allow = action == "allow";
        const auto cfg = data::config();
        const bool ok = data::add_user_rule(cfg, domain, allow);
        if (ok) {
            peer_group::notify_config_changed(cfg);
        }
        return render_page(req, ok ? (allow ? "Allowed " + domain : "Blocked " + domain) : "Rule update failed.", !ok);
    }
    return render_page(req, "Unknown action.", true);
}

#include <algorithm>
#include <ctime>
#include <format>
#include <revet/htmx.hpp>
#include <revet/sanitize.hpp>
#include <revet/svg.hpp>
#include <revet/web.hpp>

#include "blockhead/logview.hpp"
#include "data.hpp"

namespace {

struct Range {
    unsigned hours;
    unsigned step; // hours in one bar
    std::string_view key;
    std::string_view label;
};
constexpr Range k_ranges[] = {{24, 1, "day", "24h"}, {168, 4, "week", "7d"}, {720, 24, "month", "30d"}};

auto range_for(std::string_view key) -> const Range& {
    const auto* it = std::ranges::find(k_ranges, key, &Range::key);
    return it == std::end(k_ranges) ? k_ranges[0] : *it;
}

struct Refresh {
    unsigned seconds;
    std::string_view key;
    std::string_view label;
};
constexpr Refresh k_refreshes[] = {{0, "off", "off"}, {2, "2", "2s"}, {5, "5", "5s"}, {15, "15", "15s"}, {60, "60", "60s"}};

auto refresh_for(std::string_view key) -> const Refresh& {
    const auto* it = std::ranges::find(k_refreshes, key, &Refresh::key);
    return it == std::end(k_refreshes) ? k_refreshes[4] : *it;
}

auto href_for(const Range& range, const Refresh& refresh) -> std::string {
    std::string out(urls::index);
    bool first = true;
    const auto add = [&](std::string_view k, std::string_view v) {
        out += first ? '?' : '&';
        first = false;
        out += k;
        out += '=';
        out += v;
    };
    if (range.hours != 24) {
        add("range", range.key);
    }
    if (refresh.seconds != 60) {
        add("refresh", refresh.key);
    }
    return out;
}

auto chips(const Range& now, const Refresh& ref) -> html::Node {
    html::Node out;
    for (const Range& r : k_ranges) {
        const std::string href = href_for(r, ref);
        out.str += html::a{html::attr.href(href),
                           htmx::attr::get(href),
                           htmx::attr::target(ui_ids::page),
                           htmx::attr::push_url("true"),
                           r.hours == now.hours ? html::Node{styles::on} : html::Node{},
                           r.label}
                       .str;
    }
    return html::div{styles::chips, out};
}

auto refresh_chips(const Range& range, const Refresh& now) -> html::Node {
    html::Node out;
    for (const Refresh& rf : k_refreshes) {
        const std::string href = href_for(range, rf);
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

auto pct_num(std::uint64_t part, std::uint64_t whole) -> double {
    return whole == 0 ? 0.0 : 100.0 * static_cast<double>(part) / static_cast<double>(whole);
}

auto percent(std::uint64_t part, std::uint64_t whole) -> std::string {
    return whole == 0 ? "0%" : std::format("{:.1f}%", pct_num(part, whole));
}

auto stat_cell(std::string value, std::string_view label, std::string note, html::Node tone = {},
               std::string_view href = {}) -> html::Node {
    if (!href.empty()) {
        return html::a{styles::stat,
                       tone,
                       html::attr.href(href),
                       html::span{styles::statlabel, label},
                       html::b{std::move(value)},
                       html::span{styles::statnote, std::move(note)}};
    }
    return html::div{styles::stat, tone, html::span{styles::statlabel, label}, html::b{std::move(value)},
                     html::span{styles::statnote, std::move(note)}};
}

auto clock(std::uint64_t at, const char* format) -> std::string {
    const auto t = static_cast<std::time_t>(at);
    std::tm tm{};
    localtime_r(&t, &tm);
    char out[32] = {};
    std::strftime(out, sizeof(out), format, &tm);
    return out;
}

auto fmt_ms(double ms) -> std::string {
    return ms < 10.0 ? std::format("{:.1f} ms", ms) : std::format("{:.0f} ms", ms);
}

auto mix_strip(const blockhead::Summary& sum) -> html::Node {
    const std::uint64_t known = sum.cached + sum.answered + sum.blocked;
    const std::uint64_t other = sum.queries > known ? sum.queries - known : 0;
    const auto seg = [&](std::uint64_t n, html::Node cls) -> html::Node {
        if (n == 0 || sum.queries == 0) {
            return {};
        }
        return html::div{cls, html::attr("style", std::format("width:{:.2f}%", pct_num(n, sum.queries)))};
    };
    const auto item = [&](html::Node sw, std::string_view name, std::uint64_t n) -> html::Node {
        return html::span{styles::legitem, sw, html::span{name}, html::b{percent(n, sum.queries)},
                          html::span{styles::dim, grouped(n)}};
    };
    return html::div{styles::mixstrip,
                     html::div{styles::mixbar, seg(sum.cached, styles::segcached),
                               seg(sum.answered, styles::segupstream), seg(sum.blocked, styles::segblocked),
                               seg(other, styles::segother)},
                     html::div{styles::legend, item(html::span{styles::swatch, styles::swcached}, "CACHE", sum.cached),
                               item(html::span{styles::swatch, styles::swupstream}, "UPSTREAM", sum.answered),
                               item(html::span{styles::swatch, styles::swblocked}, "BLOCKED", sum.blocked),
                               other > 0 ? item(html::span{styles::swatch, styles::swother}, "OTHER", other)
                                         : html::Node{}}};
}

struct Bucket {
    std::uint64_t start = 0;
    std::uint64_t queries = 0;
    std::uint64_t blocked = 0;
    std::uint64_t cached = 0;
    std::uint64_t answered = 0;
    std::uint64_t upstream_us = 0;
};

auto bucket_hours(const blockhead::Summary& sum, const Range& range) -> std::vector<Bucket> {
    std::vector<Bucket> bars((sum.hours.size() + range.step - 1) / range.step);
    for (std::size_t i = 0; i < sum.hours.size(); ++i) {
        Bucket& b = bars[i / range.step];
        const auto& h = sum.hours[i];
        if (b.start == 0) {
            b.start = h.start;
        }
        b.queries += h.queries;
        b.blocked += h.blocked;
        b.cached += h.cached;
        b.answered += h.answered;
        b.upstream_us += h.upstream_us;
    }
    return bars;
}

auto volume_plot(const std::vector<Bucket>& bars, const Range& range) -> html::Node {
    std::uint64_t top = 0;
    for (const auto& b : bars) {
        top = std::max(top, b.queries);
    }
    const int w = std::max(1, static_cast<int>(bars.size())) * 12;
    const int h = 120;
    html::Node marks;
    for (int gy : {0, 40, 80, 120}) {
        marks.str +=
            svg::line{styles::gridline, svg::attr.x1(0), svg::attr.y1(gy), svg::attr.x2(w), svg::attr.y2(gy)}.str;
    }
    for (std::size_t i = 0; i < bars.size() && top != 0; ++i) {
        const auto& b = bars[i];
        const int x = static_cast<int>(i * 12) + 1;
        const int bw = 10;
        int y = h;
        const auto stack = [&](std::uint64_t n, html::Node cls) -> html::Node {
            if (n == 0) {
                return {};
            }
            const int bh = std::max(1, static_cast<int>((n * static_cast<std::uint64_t>(h)) / top));
            const int top_y = std::max(0, y - bh);
            const int actual = y - top_y;
            y = top_y;
            return svg::rect{cls, svg::attr.x(x), svg::attr.y(top_y), svg::attr.width(bw), svg::attr.height(actual)};
        };
        const std::uint64_t known = b.cached + b.answered + b.blocked;
        const std::uint64_t other = b.queries > known ? b.queries - known : 0;
        const std::string tip = std::format("{} · {} ({} cache, {} up, {} blocked)",
                                            clock(b.start, range.hours == 24 ? "%H:%M" : "%b %-d %H:%M"),
                                            grouped(b.queries), grouped(b.cached), grouped(b.answered),
                                            grouped(b.blocked));
        marks.str += svg::g{styles::bargroup, svg::title{tip}, stack(b.cached, styles::barcached),
                            stack(b.answered, styles::barupstream), stack(other, styles::barother),
                            stack(b.blocked, styles::barblocked)}
                         .str;
    }
    const std::string unit = range.step == 1 ? "/h" : range.step == 24 ? "/d" : "/4h";
    return html::section{
        styles::plot,
        html::div{styles::plothead, html::h2{"Traffic"}, html::span{styles::plotsub, "MAX " + grouped(top) + unit}},
        svg::svg{svg::attr.viewbox(0, 0, w, h), svg::attr.preserveAspectRatio("none"), svg::attr.role("img"),
                 svg::attr.aria_label("Queries over time"), std::move(marks)},
        html::div{styles::axis,
                  html::span{bars.empty() ? "" : clock(bars.front().start, range.hours == 24 ? "%H:%M" : "%b %-d")},
                  html::span{"NOW"}}};
}

auto latency_plot(const std::vector<Bucket>& bars, const Range& range) -> html::Node {
    double peak = 0;
    double sum_ms = 0;
    std::size_t count = 0;
    std::vector<double> vals;
    vals.reserve(bars.size());
    for (const auto& b : bars) {
        const double ms =
            b.answered == 0 ? 0.0 : static_cast<double>(b.upstream_us) / 1000.0 / static_cast<double>(b.answered);
        vals.push_back(ms);
        if (b.answered > 0) {
            peak = std::max(peak, ms);
            sum_ms += ms;
            ++count;
        }
    }
    const int w = std::max(1, static_cast<int>(bars.size())) * 12;
    const int h = 64;
    html::Node marks;
    for (int gy : {0, 32, 64}) {
        marks.str +=
            svg::line{styles::gridline, svg::attr.x1(0), svg::attr.y1(gy), svg::attr.x2(w), svg::attr.y2(gy)}.str;
    }
    for (std::size_t i = 0; i < bars.size() && peak > 0; ++i) {
        if (vals[i] <= 0) {
            continue;
        }
        const int bh = std::max(2, static_cast<int>((vals[i] * h) / peak));
        const std::string tip = std::format("{} · avg {}", clock(bars[i].start, range.hours == 24 ? "%H:%M" : "%b %-d %H:%M"),
                                            fmt_ms(vals[i]));
        marks.str += svg::g{styles::bargroup, svg::title{tip},
                            svg::rect{styles::barlat, svg::attr.x(static_cast<int>(i * 12) + 1), svg::attr.y(h - bh),
                                      svg::attr.width(10), svg::attr.height(bh)}}
                         .str;
    }
    const double avg = count == 0 ? 0.0 : sum_ms / static_cast<double>(count);
    return html::section{
        styles::plot, styles::plotlat,
        html::div{styles::plothead, html::h2{"Upstream latency"},
                  html::span{styles::plotsub, count == 0 ? "NO DATA" : std::format("AVG {} · MAX {}", fmt_ms(avg), fmt_ms(peak))}},
        svg::svg{svg::attr.viewbox(0, 0, w, h), svg::attr.preserveAspectRatio("none"), svg::attr.role("img"),
                 svg::attr.aria_label("Upstream latency over time"), std::move(marks)}};
}

// Each row is the link to the log for that name or client.
auto top_col(std::string_view title, const std::vector<blockhead::Counted>& rows, std::string_view field,
             bool is_blocked = false, const std::map<std::string, std::string>* labels = nullptr) -> html::Node {
    const std::uint32_t peak = rows.empty() ? 1U : std::max<std::uint32_t>(1U, rows.front().count);
    html::Node out;
    for (const auto& row : rows) {
        const double width = 100.0 * static_cast<double>(row.count) / static_cast<double>(peak);
        const std::string_view friendly = labels != nullptr ? data::label_for(*labels, row.label) : std::string_view{};
        const std::string_view shown = friendly.empty() ? std::string_view(row.label) : friendly;
        out.str += html::a{styles::row, is_blocked ? html::Node{styles::rowhit} : html::Node{},
                           html::attr.title(row.label),
                           html::attr.href(std::format("{}?{}={}{}", urls::log, field, sanitize::url_encode(row.label),
                                                       is_blocked ? "&blocked=1" : "")),
                           html::span{shown}, html::b{grouped(row.count)},
                           html::span{styles::rowline, html::attr("style", std::format("width:{:.1f}%", width))}}
                       .str;
    }
    return html::section{styles::topcol, html::h2{title},
                         rows.empty() ? html::Node{html::p{styles::empty, "NONE"}} : out};
}

} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    const Range& range = range_for(req.query.get_view("range"));
    const Refresh& refresh = refresh_for(req.query.get_view("refresh"));
    const auto config = data::config();
    blockhead::Summary sum;
    if (config.log_path.empty() || !blockhead::read_summary(config.log_path, range.hours, sum)) {
        return layout(req, "Overview", html::p{styles::dim, "No query log."});
    }
    const std::string here = href_for(range, refresh);
    const std::vector<Bucket> bars = bucket_hours(sum, range);
    const double qpm =
        range.hours == 0 ? 0.0 : static_cast<double>(sum.queries) / (static_cast<double>(range.hours) * 60.0);
    const std::string lat_note = sum.p50_ms > 0
                                     ? std::format("avg {} / p99 {}", fmt_ms(sum.upstream_ms), fmt_ms(sum.p99_ms))
                                     : (sum.failed > 0 ? grouped(sum.failed) + " failed" : std::string("mean"));
    const std::string lat_val = sum.p50_ms > 0 ? fmt_ms(sum.p50_ms) : fmt_ms(sum.upstream_ms);
    const auto client_labels = data::labels(config);
    return layout(
        req, "Overview",
        html::div{refresh.seconds > 0 ? htmx::attr::get(here) : html::Node{},
                  refresh.seconds > 0 ? htmx::attr::trigger(std::format("every {}s", refresh.seconds)) : html::Node{},
                  refresh.seconds > 0 ? htmx::attr::target(ui_ids::page) : html::Node{},
                  html::div{styles::toolbar, html::h1{styles::title, "Overview"},
                            html::div{styles::toolright, refresh_chips(range, refresh),
                                      html::span{styles::dim, "·"}, chips(range, refresh)}},
                  html::div{styles::stats,
                            stat_cell(grouped(sum.queries), "Queries", std::format("{:.1f}/min", qpm), {}, urls::log),
                            stat_cell(percent(sum.blocked, sum.queries), "Blocked", grouped(sum.blocked) + " dropped",
                                      styles::stathit, std::string(urls::log) + "?blocked=1"),
                            stat_cell(percent(sum.cached, sum.queries), "Cache hit", grouped(sum.cached) + " local"),
                            stat_cell(lat_val, sum.p50_ms > 0 ? "Upstream p50" : "Upstream avg", lat_note)},
                  mix_strip(sum), volume_plot(bars, range), latency_plot(bars, range),
                  html::div{styles::tops, top_col("Top domains", sum.top_names, "q"),
                            top_col("Top blocked", sum.top_blocked, "q", true),
                            top_col("Top clients", sum.top_clients, "client", false, &client_labels)}});
}

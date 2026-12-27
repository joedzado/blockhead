#pragma once
// Ids and small helpers the pages share.

#include <cstdint>
#include <revet/html.hpp>
#include <revet/svg.hpp>
#include <string>

#include "styles.hpp"

namespace ui_ids {
inline constexpr html::id page{"page"};   // the content under the header; swaps land here
inline constexpr html::id rows{"rows"};   // the log's table body
inline constexpr html::id found{"found"}; // the log's match count badge
} // namespace ui_ids

// 1234567 -> "1,234,567"
inline auto grouped(std::uint64_t n) -> std::string {
    std::string out = std::to_string(n);
    for (std::size_t at = out.size(); at > 3;) {
        at -= 3;
        out.insert(at, ",");
    }
    return out;
}

// Dual mark: Resolver Nodes (11) at rest, Prompt Face (19) while pressed.
inline auto brand_mark() -> html::Node {
    const html::Node nodes = svg::svg{
        styles::mark,
        styles::markidle,
        svg::attr.viewbox(0, 0, 16, 16),
        html::attr("aria-hidden", "true"),
        svg::rect{svg::attr.x(0.75), svg::attr.y(0.75), svg::attr.width(14.5), svg::attr.height(14.5),
                  svg::attr.fill("none"), svg::attr.stroke("currentColor"), svg::attr.stroke_width(1.5)},
        svg::line{svg::attr.x1(5), svg::attr.y1(5.5), svg::attr.x2(11), svg::attr.y2(5.5),
                  svg::attr.stroke("currentColor"), svg::attr.stroke_width(1.2)},
        svg::circle{svg::attr.cx(4.5), svg::attr.cy(5.5), svg::attr.r(2), svg::attr.fill("var(--bg)"),
                    svg::attr.stroke("currentColor"), svg::attr.stroke_width(1.5)},
        svg::circle{svg::attr.cx(11.5), svg::attr.cy(5.5), svg::attr.r(2), svg::attr.fill("var(--bg)"),
                    svg::attr.stroke("currentColor"), svg::attr.stroke_width(1.5)},
        svg::line{svg::attr.x1(3.5), svg::attr.y1(11), svg::attr.x2(12.5), svg::attr.y2(11),
                  svg::attr.stroke("var(--signal)"), svg::attr.stroke_width(2)}};
    const html::Node prompt = svg::svg{
        styles::mark,
        styles::markpress,
        svg::attr.viewbox(0, 0, 16, 16),
        html::attr("aria-hidden", "true"),
        svg::rect{svg::attr.x(0), svg::attr.y(0), svg::attr.width(16), svg::attr.height(16),
                  svg::attr.fill("currentColor")},
        svg::path{svg::attr.d("M3 4l2.5 2L3 8"), svg::attr.fill("none"), svg::attr.stroke("var(--bg)"),
                  svg::attr.stroke_width(1.6)},
        svg::path{svg::attr.d("M13 4l-2.5 2L13 8"), svg::attr.fill("none"), svg::attr.stroke("var(--bg)"),
                  svg::attr.stroke_width(1.6)},
        svg::rect{svg::attr.x(4), svg::attr.y(10.5), svg::attr.width(8), svg::attr.height(2.2),
                  svg::attr.fill("var(--signal)")}};
    return html::span{styles::markbox, nodes, prompt};
}

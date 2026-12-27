#include <algorithm>
#include <charconv>
#include <ctime>
#include <format>
#include <revet/htmx.hpp>
#include <revet/web.hpp>

#include "data.hpp"
#include "peer_group.hpp"

namespace {

auto sync_age(std::int64_t ts) -> std::string {
    if (ts <= 0) {
        return "—";
    }
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    const std::int64_t d = now > ts ? now - ts : 0;
    if (d < 90) {
        return "just now";
    }
    if (d < 2 * 3600) {
        return std::format("{}m ago", d / 60);
    }
    if (d < 2 * 86400) {
        return std::format("{}h ago", d / 3600);
    }
    return std::format("{}d ago", d / 86400);
}

auto parse_port(std::string_view s, int fallback = 22) -> int {
    if (s.empty()) {
        return fallback;
    }
    int v = 0;
    const auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), v);
    return (err == std::errc{} && end == s.data() + s.size() && v >= 1 && v <= 65535) ? v : -1;
}

auto render_page(const web::Request& req, std::string_view notice = {}, bool is_err = false) -> web::Response {
    const auto cfg = data::config();
    const auto uid = peer_group::current_user_id(req).value_or("");
    const bool has_passkey = !uid.empty() && peer_group::user_has_passkey(uid);
    const bool has_pw = !uid.empty() && peer_group::user_has_password(uid);

    const auto self = peer_group::instance_info();
    const auto link = peer_group::current_primary_link();
    const bool advertising = !link.has_value() && self.advertising_until > 0;
    if (advertising) {
        peer_group::refresh_advertising_beacon(cfg, req);
    }

    const auto adopted = peer_group::adopted_peers();
    const auto discovered = peer_group::discovered_peers(cfg);
    const auto legacy_peers = data::peer_statuses(cfg);
    const auto vip_st = peer_group::vip_state(cfg);
    const auto order = peer_group::failover_order(cfg);

    std::size_t total_instances = adopted.size() + legacy_peers.size();
    std::size_t healthy = 0;
    std::int64_t latest_sync = link ? link->last_sync : 0;
    html::Node rows;

    for (const auto& p : adopted) {
        if (p.up) {
            ++healthy;
        }
        latest_sync = std::max(latest_sync, p.last_sync);
        const std::string sync_text =
            p.last_sync == 0 ? "pending" : (p.sync_ok ? sync_age(p.last_sync) : "fail: " + p.sync_detail);
        const html::Node sync_cls = p.last_sync > 0 && !p.sync_ok ? styles::taghit : styles::dim;
        rows.str +=
            html::tr{html::td{styles::mono, p.name},
                     html::td{styles::colstatus, styles::tagok, "E2E"},
                     html::td{styles::mono, styles::dim, p.dns_addr},
                     html::td{styles::mono, styles::dim, p.fingerprint},
                     html::td{styles::colstatus, p.up ? styles::tagok : styles::taghit, p.up ? "UP" : "DOWN"},
                     html::td{styles::mono, p.up ? std::format("{:.1f} ms", p.rtt_ms) : std::string("—")},
                     html::td{styles::mono, sync_cls, sync_text},
                     html::td{styles::colstate,
                              html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                                         html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                     html::attr.value("revoke")},
                                         html::input{html::attr.type("hidden"), html::attr.name("name"),
                                                     html::attr.value(p.name)},
                                         html::button{styles::btnact, html::attr.type("submit"), "REVOKE"}}}}
                .str;
    }

    for (const auto& p : legacy_peers) {
        if (p.up) {
            ++healthy;
        }
        latest_sync = std::max(latest_sync, p.last_sync);
        const std::string sync_text =
            p.primary ? "source"
                      : (p.last_sync == 0 ? "never" : (p.sync_ok ? sync_age(p.last_sync) : "fail: " + p.sync_detail));
        const html::Node sync_cls = !p.primary && p.last_sync > 0 && !p.sync_ok ? styles::taghit : styles::dim;
        rows.str +=
            html::tr{html::td{styles::mono, p.name},
                     html::td{styles::colstatus, p.primary ? styles::tagok : styles::tagdim, p.primary ? "PRI" : "SSH"},
                     html::td{styles::mono, styles::dim, p.addr},
                     html::td{styles::mono, styles::dim, p.primary ? self.fingerprint : std::string("—")},
                     html::td{styles::colstatus, p.up ? styles::tagok : styles::taghit, p.up ? "UP" : "DOWN"},
                     html::td{styles::mono, p.up ? std::format("{:.1f} ms", p.rtt_ms) : std::string("—")},
                     html::td{styles::mono, sync_cls, sync_text},
                     html::td{styles::colstate,
                              html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                                         html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                     html::attr.value("remove")},
                                         html::input{html::attr.type("hidden"), html::attr.name("name"),
                                                     html::attr.value(p.name)},
                                         html::button{styles::btnact, html::attr.type("submit"), "DEL"}}}}
                .str;
    }

    // Step 4 & 5: Incoming join requests with passkey / account step-up authorization.
    html::Node incoming_section;
    if (!discovered.empty()) {
        html::Node drows;
        for (const auto& d : discovered) {
            const html::Node pw_form =
                has_pw ? html::Node{html::form{
                             styles::inlineform, html::attr("style", "margin:0"), htmx::attr::post(urls::peers),
                             htmx::attr::target(ui_ids::page),
                             html::input{html::attr.type("hidden"), html::attr.name("action"),
                                         html::attr.value("authorize_pw")},
                             html::input{html::attr.type("hidden"), html::attr.name("box_pk"),
                                         html::attr.value(d.box_pk_hex)},
                             html::input{html::attr.type("password"), html::attr.name("password"),
                                         html::attr.placeholder("confirm password"),
                                         html::attr("style", "width:150px;padding:7px 9px;font:400 12px/1 var(--mono);"
                                                             "color:var(--ink);background:var(--wash);"
                                                             "border:1px solid var(--rule)")},
                             html::button{styles::btn,
                                          html::attr("style", "padding:7px 10px;border:1px solid var(--rule)"),
                                          html::attr.type("submit"), "Approve"}}}
                       : html::Node{};
            drows.str +=
                html::tr{
                    html::td{styles::mono, d.name},
                    html::td{styles::mono, styles::dim, d.dns_addr},
                    html::td{styles::mono, styles::tagok, d.fingerprint},
                    html::td{styles::mono, styles::dim, sync_age(d.seen)},
                    html::td{html::div{
                        html::attr("style", "display:flex;align-items:center;gap:8px;flex-wrap:wrap"),
                        html::button{styles::primary, html::attr.type("button"),
                                     html::attr("data-passkey", "authorize"), html::attr("data-peer-pk", d.box_pk_hex),
                                     html::attr("data-enroll-first", has_passkey ? "0" : "1"), "Approve w/ Passkey"},
                        pw_form}},
                    html::td{styles::colstate,
                             html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                                        html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                    html::attr.value("dismiss")},
                                        html::input{html::attr.type("hidden"), html::attr.name("box_pk"),
                                                    html::attr.value(d.box_pk_hex)},
                                        html::button{styles::btnact, html::attr.type("submit"), "DISMISS"}}}}
                    .str;
        }
        incoming_section = html::section{
            styles::plot,
            html::div{styles::plothead, html::h2{"Join requests"},
                      html::span{styles::taghit, styles::mono, std::to_string(discovered.size()) + " WAITING"}},
            html::p{styles::splitnote, "Confirm the code matches the new instance, then approve to start syncing."},
            html::div{
                styles::tablewrap,
                html::table{styles::lists,
                            html::thead{html::tr{html::th{"Instance"}, html::th{"Address"}, html::th{"Code"},
                                                 html::th{"Seen"}, html::th{"Action"}, html::th{styles::colstate, ""}}},
                            html::tbody{std::move(drows)}}},
            html::p{html::attr.id("passkey-status"), styles::dim, styles::mono,
                    html::attr("style", "margin:10px 0 0;font-size:11.5px")}};
    }

    // Step 3: Secondary join / waiting / connected state — zero config, one click.
    html::Node join_section;
    if (link) {
        const std::string vip_note =
            vip_st.vip.empty()
                ? std::string{}
                : std::format(" · VIP {} (rank #{}, {})", vip_st.vip, vip_st.self_rank,
                              vip_st.held ? "ACTIVE" : (vip_st.err.empty() ? "standby" : vip_st.err));
        join_section = html::section{
            styles::plot,
            html::div{styles::plothead, html::h2{"Linked to primary"},
                      html::span{vip_st.held ? styles::tagok : styles::tagok, styles::mono,
                                 vip_st.held ? "CONNECTED · VIP ACTIVE" : "CONNECTED"}},
            html::div{
                html::attr("style",
                           "display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap"),
                html::p{styles::splitnote, html::attr("style", "margin:0"),
                        std::format("Synced from {} · last sync {}{}", link->primary_name, sync_age(link->last_sync),
                                    vip_note)},
                html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                           html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("leave")},
                           html::button{styles::btnact, html::attr.type("submit"), "LEAVE"}}}};
    } else if (advertising) {
        const auto rem = std::max<std::int64_t>(
            1, (self.advertising_until - static_cast<std::int64_t>(std::time(nullptr)) + 59) / 60);
        join_section = html::section{
            styles::plot,
            htmx::attr::get(urls::peers),
            htmx::attr::trigger("every 3s"),
            htmx::attr::target(ui_ids::page),
            html::div{styles::plothead, html::h2{"Waiting for primary"},
                      html::span{styles::taghit, styles::mono, std::format("WAITING · {}M LEFT", rem)}},
            html::div{
                html::attr("style",
                           "display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap"),
                html::p{
                    styles::splitnote, html::attr("style", "margin:0"),
                    std::format("Open your primary Blockhead and approve {} · Code {}", self.name, self.fingerprint)},
                html::form{
                    styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                    html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("stop_join")},
                    html::button{styles::btnact, html::attr.type("submit"), "CANCEL"}}}};
    } else if (adopted.empty()) {
        join_section = html::section{
            styles::plot, html::div{styles::plothead, html::h2{"Join peer group"}},
            html::div{
                html::attr("style",
                           "display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap"),
                html::p{styles::splitnote, html::attr("style", "margin:0"),
                        "Link this instance to your primary Blockhead for automatic config sync."},
                html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                           html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("join")},
                           html::button{styles::primary, html::attr.type("submit"), "Join"}}}};
    }

    // Virtual IP & Failover priority (configured on primary, synced to all adopted peers).
    html::Node vip_section;
    if (!link) {
        const std::string vip_pill =
            vip_st.vip.empty()
                ? "OFF"
                : (vip_st.held
                       ? ("ACTIVE" + (vip_st.active_iface.empty() ? std::string{} : " · " + vip_st.active_iface))
                       : (!vip_st.err.empty() ? "ERROR" : "STANDBY"));
        const html::Node vip_pill_cls =
            vip_st.vip.empty() ? styles::dim : (vip_st.held ? styles::tagok : (!vip_st.err.empty() ? styles::taghit : styles::dim));

        html::Node order_rows;
        for (std::size_t i = 0; i < order.size(); ++i) {
            const auto& m = order[i];
            const bool is_first = (i == 0);
            const bool is_last = (i + 1 == order.size());
            const html::Node up_btn =
                is_first ? html::Node{}
                         : html::Node{html::form{
                               styles::out, html::attr("style", "display:inline"), htmx::attr::post(urls::peers),
                               htmx::attr::target(ui_ids::page),
                               html::input{html::attr.type("hidden"), html::attr.name("action"),
                                           html::attr.value("move_vip")},
                               html::input{html::attr.type("hidden"), html::attr.name("key"), html::attr.value(m.key)},
                               html::input{html::attr.type("hidden"), html::attr.name("delta"), html::attr.value("-1")},
                               html::button{styles::btnact, html::attr.type("submit"),
                                            html::attr("title", "Move up in failover priority"), "▲"}}};
            const html::Node down_btn =
                is_last ? html::Node{}
                        : html::Node{html::form{
                              styles::out, html::attr("style", "display:inline"), htmx::attr::post(urls::peers),
                              htmx::attr::target(ui_ids::page),
                              html::input{html::attr.type("hidden"), html::attr.name("action"),
                                          html::attr.value("move_vip")},
                              html::input{html::attr.type("hidden"), html::attr.name("key"), html::attr.value(m.key)},
                              html::input{html::attr.type("hidden"), html::attr.name("delta"), html::attr.value("1")},
                              html::button{styles::btnact, html::attr.type("submit"),
                                           html::attr("title", "Move down in failover priority"), "▼"}}};
            const html::Node vip_badge =
                (m.is_primary && vip_st.held)
                    ? html::Node{html::span{styles::tagok, styles::mono, "VIP"}}
                    : html::Node{html::span{styles::dim, styles::mono, m.rank == 1 ? "PRIMARY" : std::format("FALLBACK {}", m.rank - 1)}};
            order_rows.str +=
                html::tr{
                    html::td{styles::mono, std::format("#{}", m.rank)},
                    html::td{styles::mono, m.name},
                    html::td{styles::mono, styles::dim, m.dns_addr},
                    html::td{styles::colstatus, vip_badge},
                    html::td{styles::colstate,
                             html::div{html::attr("style", "display:inline-flex;gap:8px;align-items:center"), up_btn,
                                       down_btn}}}
                    .str;
        }

        const html::Node disable_form =
            vip_st.vip.empty()
                ? html::Node{}
                : html::Node{html::form{
                      styles::out, html::attr("style", "display:inline-block"), htmx::attr::post(urls::peers),
                      htmx::attr::target(ui_ids::page),
                      html::input{html::attr.type("hidden"), html::attr.name("action"),
                                  html::attr.value("disable_vip")},
                      html::button{styles::btn, html::attr("style", "padding:8px 12px;border:1px solid var(--rule)"),
                                   html::attr.type("submit"), "Disable"}}};

        vip_section = html::section{
            styles::plot,
            html::div{styles::plothead, html::h2{"Virtual IP & Failover"},
                      html::span{vip_pill_cls, styles::mono, vip_pill}},
            html::p{styles::splitnote,
                    "Point router DHCP DNS1 at this shared IP; peers claim it in priority order if higher peers go down."},
            html::div{
                html::attr("style", "display:flex;align-items:center;gap:10px;flex-wrap:wrap"),
                html::form{
                    styles::inlineform, html::attr("style", "margin:0;flex:1;min-width:280px"),
                    htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                    html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("save_vip")},
                    html::search_input{html::attr.name("vip"), html::attr.value(vip_st.vip),
                                       html::attr.placeholder("192.168.1.53/24"), html::attr.autocomplete("off"),
                                       html::attr("aria-label", "Virtual IP CIDR")},
                    html::search_input{html::attr.name("iface"), html::attr.value(vip_st.iface),
                                       html::attr.placeholder("interface (auto)"), html::attr.autocomplete("off"),
                                       html::attr("style", "max-width:150px"),
                                       html::attr("aria-label", "Network interface")},
                    html::button{styles::primary, html::attr.type("submit"), "Save"}},
                disable_form},
            vip_st.err.empty()
                ? html::Node{}
                : html::Node{html::p{styles::taghit, styles::mono,
                                     html::attr("style", "margin:10px 0 0;font-size:11.5px"), vip_st.err}},
            (vip_st.vip.empty() && order.size() <= 1)
                ? html::Node{}
                : html::Node{html::div{
                      styles::tablewrap, html::attr("style", "margin-top:14px"),
                      html::table{styles::lists,
                                  html::thead{html::tr{html::th{"Rank"}, html::th{"Instance"}, html::th{"DNS"},
                                                       html::th{styles::colstatus, "Role"},
                                                       html::th{styles::colstate, "Order"}}},
                                  html::tbody{std::move(order_rows)}}}}};
    }

    const html::Node msg =
        notice.empty() ? html::Node{} : html::span{is_err ? styles::taghit : styles::dim, styles::mono, notice};
    return layout(
        req, "Peers",
        html::div{
            html::div{styles::toolbar, html::h1{styles::title, "Peers"},
                      html::div{styles::toolright, msg,
                                html::form{styles::out, htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                                           html::input{html::attr.type("hidden"), html::attr.name("action"),
                                                       html::attr.value("sync")},
                                           html::button{styles::primary, html::attr.type("submit"), "Sync all"}}}},
            html::div{styles::liststats,
                      html::div{styles::stat, html::span{styles::statlabel, "Instances"},
                                html::b{std::to_string(total_instances)},
                                html::span{styles::statnote, "primary + secondaries"}},
                      html::div{styles::stat, html::span{styles::statlabel, "Healthy"},
                                html::b{std::format("{}/{}", healthy, total_instances)},
                                html::span{styles::statnote, "live DNS probe"}},
                      html::div{styles::stat, html::span{styles::statlabel, "Last sync"},
                                html::b{sync_age(latest_sync)},
                                html::span{styles::statnote, "encrypted config + rules"}}},
            std::move(incoming_section), std::move(join_section), std::move(vip_section),
            total_instances == 0
                ? html::Node{html::p{styles::empty, "No peers in this group yet."}}
                : html::Node{html::div{
                      styles::tablewrap,
                      html::table{styles::lists,
                                  html::thead{html::tr{html::th{"Instance"}, html::th{styles::colstatus, "Mode"},
                                                       html::th{"Address"}, html::th{"Key FP"},
                                                       html::th{styles::colstatus, "St"}, html::th{"RTT"},
                                                       html::th{"Sync"}, html::th{styles::colstate, ""}}},
                                  html::tbody{std::move(rows)}}}},
            html::details{
                html::attr("style", "margin-top:18px"),
                html::summary{styles::dim, styles::mono,
                              html::attr("style", "cursor:pointer;font-size:11px;letter-spacing:.06em"),
                              "MANUAL SSH PEER"},
                html::form{styles::inlineform, html::attr("style", "padding:12px 0;margin:0"),
                           htmx::attr::post(urls::peers), htmx::attr::target(ui_ids::page),
                           html::input{html::attr.type("hidden"), html::attr.name("action"), html::attr.value("add")},
                           html::search_input{html::attr.name("name"), html::attr.placeholder("name"),
                                              html::attr.autocomplete("off"), html::attr("aria-label", "Peer name")},
                           html::search_input{html::attr.name("addr"), html::attr.placeholder("192.0.2.2:53"),
                                              html::attr.autocomplete("off"), html::attr("aria-label", "DNS address")},
                           html::search_input{html::attr.name("ssh"), html::attr.placeholder("user@host or local"),
                                              html::attr.autocomplete("off"), html::attr("aria-label", "SSH target")},
                           html::search_input{html::attr.name("port"), html::attr.placeholder("22"),
                                              html::attr("style", "max-width:72px"), html::attr.autocomplete("off"),
                                              html::attr("aria-label", "SSH port")},
                           html::button{styles::primary, html::attr.type("submit"), "Add"}}}});
}

} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    return render_page(req);
}

static auto render_post(const web::Request& req) -> web::Response {
    const auto cfg = data::config();
    const std::string action = req.form.get("action");
    if (action == "sync") {
        const bool e2e_ok = peer_group::sync_all_adopted_peers(cfg);
        const bool ssh_ok = data::sync_peers(cfg);
        return render_page(req, (e2e_ok && ssh_ok) ? "Synced peers." : "Some peers failed to sync.",
                           !(e2e_ok && ssh_ok));
    }
    if (action == "join") {
        const bool ok = peer_group::start_advertising(cfg, req, req.form.get("name"), req.form.get("primary_dns"),
                                                      req.form.get("web_url"));
        return render_page(req, ok ? "Waiting for primary to approve…" : "Join request sent — waiting for primary…",
                           false);
    }
    if (action == "stop_join") {
        peer_group::stop_advertising();
        return render_page(req, "Canceled.");
    }
    if (action == "leave") {
        peer_group::leave_peer_group();
        return render_page(req, "Left peer group.");
    }
    if (action == "authorize_pw") {
        const auto uid = peer_group::current_user_id(req);
        if (!uid || !peer_group::verify_user_password(*uid, req.form.get("password"))) {
            return render_page(req, "Password verification failed.", true);
        }
        std::string err;
        const bool ok = peer_group::adopt_discovered_peer(cfg, *uid, req.form.get("box_pk"), err);
        return render_page(req, ok ? "Approved & synced." : err, !ok);
    }
    if (action == "dismiss") {
        const bool ok = peer_group::dismiss_discovered(cfg, req.form.get("box_pk"));
        return render_page(req, ok ? "Dismissed request." : "Dismiss failed.", !ok);
    }
    if (action == "revoke") {
        const bool ok = peer_group::revoke_adopted_peer(req.form.get("name"));
        return render_page(req, ok ? "Revoked peer keys." : "Revoke failed.", !ok);
    }
    if (action == "save_vip") {
        std::string err;
        const bool ok = peer_group::save_vip_config(cfg, req.form.get("vip"), req.form.get("iface"),
                                                    req.form.get("primary_dns"), err);
        return render_page(req, ok ? "Saved Virtual IP & synced peers." : err, !ok);
    }
    if (action == "disable_vip") {
        (void)peer_group::disable_vip(cfg);
        return render_page(req, "Disabled Virtual IP.");
    }
    if (action == "move_vip") {
        const int delta = req.form.get("delta") == "-1" ? -1 : (req.form.get("delta") == "1" ? 1 : 0);
        const bool ok = delta != 0 && peer_group::move_failover_priority(cfg, req.form.get("key"), delta);
        return render_page(req, ok ? "Updated failover order & synced peers." : "Could not reorder.", !ok);
    }
    if (action == "add") {
        const int port = parse_port(req.form.get("port"), 22);
        const bool ok =
            port > 0 && data::add_peer(cfg, req.form.get("name"), req.form.get("addr"), req.form.get("ssh"), port);
        return render_page(req, ok ? "Saved peer." : "Invalid peer entry.", !ok);
    }
    if (action == "remove") {
        const bool ok = data::remove_peer(cfg, req.form.get("name"));
        return render_page(req, ok ? "Removed peer." : "Remove failed.", !ok);
    }
    return render_page(req, "Unknown action.", true);
}

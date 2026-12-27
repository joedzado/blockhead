#include "resources.hpp"

#include <revet/auth/limits.hpp>
#include <revet/auth/passkeys.hpp>
#include <revet/json.hpp>
#include <revet/json_write.hpp>

#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    peer_group::ensure_passkey_rp(req);
    const auto uid = peer_group::current_user_id(req);
    // Once a local owner exists, only the signed-in owner may register another passkey.
    if (!uid && peer_group::has_local_owner()) {
        return web::api::error(web::status::forbidden, "owner_already_exists");
    }
    std::string name = "Owner";
    try {
        if (!req.raw_body.empty()) {
            revet::json::Document doc(req.raw_body);
            if (auto n = doc.root().get("display_name", ""); !n.empty() && n.size() <= 128) {
                name = n;
            }
        }
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_request");
    }

    auto db = resources::auth_db<db::Write>();
    const auto opts = web::auth::passkeys::begin_registration(db, uid, name);
    if (!opts) {
        return web::api::error(web::status::unauthorized, "unauthorized");
    }
    revet::json::Writer w;
    w.object().key("challenge_id").value(opts->challenge_id).key("options").raw(opts->options_json).end();
    return web::Response{.body = std::move(w).str(), .content_type = "application/json"};
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}

#include "states.hpp"

#include "resources.hpp"

#include "models.hpp"

#include <revet/auth/limits.hpp>
#include <revet/auth/passkeys.hpp>
#include <revet/json.hpp>

#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    peer_group::ensure_passkey_rp(req);
    const auto uid = peer_group::current_user_id(req);
    if (!uid && peer_group::has_local_owner()) {
        return web::api::error(web::status::forbidden, "owner_already_exists");
    }
    namespace pk = web::auth::passkeys;
    std::string challenge_id, client_data, attestation, label;
    try {
        revet::json::Document doc(req.raw_body);
        auto root = doc.root();
        challenge_id = root.get("challenge_id", "");
        client_data = root.get("client_data_json", "");
        attestation = root.get("attestation_object", "");
        label = root.get("label", "");
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_request");
    }
    if (label.size() > 128) {
        label.resize(128);
    }

    auto db = resources::auth_db<db::Write>();
    const auto done = pk::finish_registration(db, challenge_id, client_data, attestation, label,
                                              uid ? pk::Expect::user(*uid) : pk::Expect::new_account());
    if (!done) {
        return web::api::error(web::status::bad_request, "registration_failed");
    }

    web::Response resp{.body = R"({"ok":true})", .content_type = "application/json"};
    if (done->new_user) {
        resp.state(Session{.user_id = done->user_id});
    }
    return resp;
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}

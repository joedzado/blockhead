#include "resources.hpp"

#include <revet/auth/passkeys.hpp>
#include <revet/json.hpp>
#include <revet/json_write.hpp>
#include <revet/web.hpp>

#include "data.hpp"
#include "peer_group.hpp"

// Step 5: Primary authorizes a discovered peer via fresh passkey assertion (JSON).
static auto render_post(const web::Request& req) -> web::Response {
    peer_group::ensure_passkey_rp(req);
    const auto uid = peer_group::current_user_id(req);
    if (!uid) {
        return web::api::error(web::status::unauthorized, "unauthorized");
    }

    std::string box_pk, challenge_id, credential_id, client_data, auth_data, signature, handle;
    try {
        revet::json::Document doc(req.raw_body);
        auto root = doc.root();
        box_pk = root.get("box_pk", "");
        challenge_id = root.get("challenge_id", "");
        credential_id = root.get("credential_id", "");
        client_data = root.get("client_data_json", "");
        auth_data = root.get("authenticator_data", "");
        signature = root.get("signature", "");
        handle = root.get("user_handle", "");
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_request");
    }

    {
        auto db = resources::auth_db<db::Write>();
        const auto verified = web::auth::passkeys::finish_login(db, challenge_id, credential_id, client_data, auth_data,
                                                                signature, handle);
        if (!verified || verified->user_id != *uid) {
            return web::api::error(web::status::unauthorized, "passkey_verification_failed");
        }
    }

    std::string err;
    if (!peer_group::adopt_discovered_peer(data::config(), *uid, box_pk, err)) {
        revet::json::Writer w;
        w.object().key("error").value(err).end();
        return web::Response{
            .body = std::move(w).str(), .content_type = "application/json", .status = web::status::bad_gateway};
    }
    return web::Response{.body = R"({"ok":true})", .content_type = "application/json"};
}

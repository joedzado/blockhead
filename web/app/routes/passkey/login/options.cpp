#include "resources.hpp"

#include <revet/auth/limits.hpp>
#include <revet/auth/passkeys_http.hpp>

#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    peer_group::ensure_passkey_rp(req);
    return web::auth::passkeys::http::login_options(req, [] { return resources::auth_db<db::Write>(); });
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}

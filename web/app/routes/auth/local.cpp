#include "states.hpp"

#include "models.hpp"

#include "routes.hpp"

#include <revet/auth/limits.hpp>
#include <revet/sanitize.hpp>
#include <revet/web.hpp>

#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    const std::string action = req.form.get("action");
    const std::string username = req.form.get("username");
    const std::string password = req.form.get("password");

    std::optional<std::string> uid;
    if (action == "signup") {
        uid = peer_group::create_local_owner(username, password);
        if (!uid) {
            return web::redirect("/_landing?err=" + sanitize::url_encode("Account exists or password < 8 chars."));
        }
    } else if (action == "login") {
        uid = peer_group::verify_local_login(username, password);
        if (!uid) {
            return web::redirect("/_landing?err=" + sanitize::url_encode("Invalid credentials."));
        }
    } else {
        return web::redirect("/_landing?err=bad_request");
    }

    auto resp = web::redirect(urls::index);
    resp.state(Session{.user_id = *uid});
    return resp;
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}

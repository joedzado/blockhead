#include <revet/csrf.hpp>
#include <revet/web.hpp>

#include "page_etag.hpp"
#include "peer_group.hpp"

void site_init() {
    peer_group::init_db();

    web::use([](const web::Request& req, const web::Next& next) -> web::Response {
        const std::string_view p = req.path.path;
        // Static assets are public.
        if (p.starts_with("/_revet/") || p.starts_with("/_app/")) {
            return next();
        }
        // Peer-to-peer endpoints authenticate with libsodium sealed boxes / bearer + Ed25519.
        if (p.starts_with("/api/peer/")) {
            return next();
        }
        // Landing page, local auth, and passkey ceremonies check/mint CSRF without requiring a session.
        if (p == "/_landing" || p == "/auth/local" || p.starts_with("/passkey/")) {
            return web::csrf::middleware(req, next);
        }
        // All app routes require either a valid local Session cookie or loopback Remote-User.
        if (!peer_group::current_user_id(req).has_value()) {
            return web::redirect("/_landing");
        }
        return web::csrf::middleware(req, next);
    });
    // Last, so it sees the finished page: an unchanged page answers a revisit with 304.
    web::use(page_etag::middleware);
}

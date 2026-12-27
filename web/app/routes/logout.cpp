#include "states.hpp"

#include "models.hpp"

#include <revet/web.hpp>

static auto render_post(const web::Request& /*req*/) -> web::Response {
    auto resp = web::redirect("/_landing");
    resp.cookies.clear<Session>();
    return resp;
}

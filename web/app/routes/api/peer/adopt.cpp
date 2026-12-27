#include <revet/web.hpp>

#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    return peer_group::receive_adoption(req.raw_body);
}

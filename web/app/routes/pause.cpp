#include <revet/web.hpp>

#include "data.hpp"
#include "peer_group.hpp"

static auto render_post(const web::Request& req) -> web::Response {
    const std::string secs = req.form.get("seconds");
    const std::string mins = req.form.get("minutes");
    std::int64_t s = 0;
    if (!mins.empty()) {
        const long long m = std::strtoll(mins.c_str(), nullptr, 10);
        if (m > 0) {
            s = m * 60;
        }
    } else if (secs == "-1") {
        s = -1;
    } else if (!secs.empty()) {
        s = std::strtoll(secs.c_str(), nullptr, 10);
    }
    const auto cfg = data::config();
    data::set_pause(cfg, s);
    peer_group::notify_config_changed(cfg);
    web::Response resp;
    resp.headers["HX-Refresh"] = "true";
    return resp;
}

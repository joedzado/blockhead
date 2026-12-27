#include "styles.hpp"

#include "routes.hpp"

#include <revet/csrf.hpp>
#include <revet/web.hpp>

#include "components.hpp"
#include "peer_group.hpp"
#include "scripts.hpp"

// Signed-out landing page. Holds no DNS data.
// When BLOCKHEAD_AUTH=proxy, delegates to reverse-proxy auth; otherwise renders local-only account / passkey sign-in.
static auto render_get(const web::Request& req) -> web::Response {
    if (peer_group::proxy_auth_mode()) {
        const std::string script_url = peer_group::proxy_signin_script();
        auto resp = web::to_response(html::html_doc{
            html::lang("en"),
            html::head{
                html::meta{html::attr.charset("utf-8")},
                html::meta{html::attr.name("viewport"), html::attr.content("width=device-width,initial-scale=1")},
                html::title{"Blockhead"}, html::link{html::attr.rel("icon"), html::attr.href("data:,")},
                html::collect_styles()},
            html::body{
                html::div{styles::welcomewrap,
                          html::main_el{styles::welcome, html::div{styles::welcomebrand, brand_mark(), "Blockhead"},
                                        html::h1{"Network DNS"}, html::p{"Recursive DNS resolver and ad blocker."},
                                        html::a{styles::key, html::attr.href(peer_group::proxy_login_url()),
                                                "Sign in"}}},
                script_url.empty() ? html::Node{}
                                   : html::script{html::attr.src(script_url), html::attr("defer", "")}},
        });
        resp.headers["Cache-Control"] = "no-store";
        return resp;
    }

    if (peer_group::current_user_id(req).has_value()) {
        return web::redirect(urls::index);
    }

    const bool has_owner = peer_group::has_local_owner();
    const std::string err = req.query.get("err");
    const html::Node err_node =
        err.empty() ? html::Node{} : html::p{styles::taghit, styles::mono, html::attr("style", "margin:0 0 14px"), err};
    const std::string csrf = web::csrf::token_from(req);

    auto resp = web::to_response(html::html_doc{
        html::lang("en"),
        html::head{html::meta{html::attr.charset("utf-8")},
                   html::meta{html::attr.name("viewport"), html::attr.content("width=device-width,initial-scale=1")},
                   html::title{"Blockhead"}, html::link{html::attr.rel("icon"), html::attr.href("data:,")},
                   html::collect_styles()},
        html::body{
            html::div{
                styles::welcomewrap,
                html::main_el{
                    styles::welcome, html::attr("data-csrf", csrf),
                    html::div{styles::welcomebrand, brand_mark(), "Blockhead"},
                    html::h1{has_owner ? "Local sign in" : "Set up local owner"},
                    html::p{has_owner ? "Private local account. Credentials never leave this instance."
                                      : "Create a local-only owner account or passkey for this instance."},
                    err_node,
                    html::div{html::attr("style", "margin-bottom:18px"),
                              html::button{styles::key, html::attr.type("button"),
                                           html::attr("data-passkey", has_owner ? "signin" : "signup"),
                                           html::attr("style", "width:100%;border:0;cursor:pointer"),
                                           has_owner ? "Sign in with Passkey" : "Create account with Passkey"}},
                    html::form{html::attr.post(), html::attr.action("/auth/local"),
                               html::attr("style", "display:flex;flex-direction:column;gap:10px;padding-top:16px;"
                                                   "border-top:1px solid var(--rule)"),
                               web::csrf::field(req),
                               html::input{html::attr.type("hidden"), html::attr.name("action"),
                                           html::attr.value(has_owner ? "login" : "signup")},
                               html::input{html::attr.type("text"), html::attr.name("username"),
                                           html::attr.placeholder("username"), html::attr.autocomplete("username"),
                                           html::attr("required", ""),
                                           html::attr("style", "padding:9px 10px;font:400 13px/1 var(--mono);"
                                                               "color:var(--ink);background:var(--wash);"
                                                               "border:1px solid var(--rule)")},
                               html::input{html::attr.type("password"), html::attr.name("password"),
                                           html::attr.placeholder(has_owner ? "password" : "password (8+ chars)"),
                                           html::attr.autocomplete(has_owner ? "current-password" : "new-password"),
                                           html::attr("required", ""),
                                           html::attr("style", "padding:9px 10px;font:400 13px/1 var(--mono);"
                                                               "color:var(--ink);background:var(--wash);"
                                                               "border:1px solid var(--rule)")},
                               html::button{styles::btn, html::attr.type("submit"),
                                            html::attr("style", "padding:9px 14px;border:1px solid var(--rule);"
                                                                "text-align:center"),
                                            has_owner ? "Sign in with password" : "Create local account"}},
                    html::p{html::attr.id("passkey-status"), styles::dim, styles::mono,
                            html::attr("style", "margin:14px 0 0;font-size:11.5px")}},
            },
            scripts::passkey_tag()}});
    resp.headers["Cache-Control"] = "no-store";
    return resp;
}

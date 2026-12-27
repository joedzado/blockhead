#pragma once
// Deployment settings, read from the [app] table of revet.toml at compile time. Change the file and rebuild.

#include "embed_config.hpp"

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc23-extensions"
inline constexpr char k_settings_text[] = {
#embed "../revet.toml"
    , 0};
#pragma clang diagnostic pop
inline constexpr embed_config::Config k_settings{k_settings_text};

#include "blockhead/regex.hpp"

#include <charconv>
#include <cstring>
#include <utility>

namespace blockhead {

namespace {

constexpr std::size_t k_max_prog = 20000;
constexpr int k_max_repeat = 1000;

bool is_alpha(std::uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

void add_folded(ByteSet& set, std::uint8_t c, bool fold) {
    set.add(c);
    if (fold && is_alpha(c)) {
        set.add(c ^ 0x20U);
    }
}

void add_range(ByteSet& set, std::uint8_t lo, std::uint8_t hi, bool fold) {
    for (unsigned c = lo; c <= hi; ++c) {
        add_folded(set, static_cast<std::uint8_t>(c), fold);
    }
}

} // namespace

struct Regex::Node {
    enum class Kind : std::uint8_t { set, cat, alt, repeat, begin, end };
    Kind kind = Kind::cat;
    ByteSet set;
    std::vector<Node> kids;
    int min = 0;
    int max = 0; // -1 for unbounded
};

struct Regex::Parser {
    std::string_view src;
    std::size_t pos = 0;
    bool fold = false;
    bool ok = true;

    [[nodiscard]] bool done() const {
        return pos >= src.size();
    }
    [[nodiscard]] char peek() const {
        return src[pos];
    }

    Node fail() {
        ok = false;
        pos = src.size();
        return {};
    }

    Node parse_alt() {
        Node first = parse_cat();
        if (done() || peek() != '|') {
            return first;
        }
        Node alt{.kind = Node::Kind::alt};
        alt.kids.push_back(std::move(first));
        while (!done() && peek() == '|') {
            ++pos;
            alt.kids.push_back(parse_cat());
        }
        return alt;
    }

    Node parse_cat() {
        Node cat{.kind = Node::Kind::cat};
        while (!done() && peek() != '|' && peek() != ')') {
            cat.kids.push_back(parse_repeat());
        }
        return cat;
    }

    // Reads "{n}", "{n,}" or "{n,m}" at pos; anything else is a literal brace.
    bool parse_counts(int& min, int& max) {
        std::size_t p = pos + 1;
        const char* end = src.data() + src.size();
        auto number = [&](int& out) {
            auto [ptr, ec] = std::from_chars(src.data() + p, end, out);
            if (ec != std::errc{} || out > k_max_repeat) {
                return false;
            }
            p = static_cast<std::size_t>(ptr - src.data());
            return true;
        };
        if (!number(min)) {
            return false;
        }
        max = min;
        if (p < src.size() && src[p] == ',') {
            ++p;
            max = -1;
            if (p < src.size() && src[p] != '}' && !number(max)) {
                return false;
            }
        }
        if (p >= src.size() || src[p] != '}' || (max != -1 && max < min)) {
            return false;
        }
        pos = p + 1;
        return true;
    }

    Node parse_repeat() {
        Node atom = parse_atom();
        while (!done()) {
            int min = 0;
            int max = -1;
            const char c = peek();
            if (c == '*') {
                ++pos;
            } else if (c == '+') {
                min = 1;
                ++pos;
            } else if (c == '?') {
                max = 1;
                ++pos;
            } else if (c != '{' || !parse_counts(min, max)) {
                break;
            }
            // A lazy mark changes which match is found, not whether one is.
            if (!done() && peek() == '?') {
                ++pos;
            }
            Node rep{.kind = Node::Kind::repeat, .min = min, .max = max};
            rep.kids.push_back(std::move(atom));
            atom = std::move(rep);
        }
        return atom;
    }

    bool class_escape(ByteSet& set, char c) {
        ByteSet cls;
        switch (c | 0x20) {
            case 'd':
                add_range(cls, '0', '9', false);
                break;
            case 'w':
                add_range(cls, '0', '9', false);
                add_range(cls, 'a', 'z', false);
                add_range(cls, 'A', 'Z', false);
                cls.add('_');
                break;
            case 's':
                for (const char s : {' ', '\t', '\n', '\r', '\f'}) {
                    cls.add(static_cast<std::uint8_t>(s));
                }
                break;
            default:
                return false;
        }
        if (c < 'a') {
            cls.invert();
        }
        for (std::size_t i = 0; i < cls.words.size(); ++i) {
            set.words[i] |= cls.words[i];
        }
        return true;
    }

    // A single escaped byte, or -1 for an escape this engine does not handle.
    static int escaped_byte(char c) {
        switch (c) {
            case 'n':
                return '\n';
            case 't':
                return '\t';
            case 'r':
                return '\r';
            case 'f':
                return '\f';
            case 'v':
                return '\v';
            default:
                break;
        }
        const auto u = static_cast<std::uint8_t>(c);
        if (is_alpha(u) || (u >= '0' && u <= '9')) {
            return -1;
        }
        return u;
    }

    Node parse_class() {
        Node node{.kind = Node::Kind::set};
        ++pos;
        bool negate = false;
        if (!done() && peek() == '^') {
            negate = true;
            ++pos;
        }
        bool first = true;
        while (true) {
            if (done()) {
                return fail();
            }
            char c = peek();
            if (c == ']' && !first) {
                ++pos;
                break;
            }
            first = false;
            if (c == '[' && pos + 1 < src.size() && src[pos + 1] == ':') {
                return fail();
            }
            ++pos;
            int lo = static_cast<std::uint8_t>(c);
            if (c == '\\') {
                if (done()) {
                    return fail();
                }
                c = src[pos++];
                if (class_escape(node.set, c)) {
                    continue;
                }
                lo = escaped_byte(c);
                if (lo < 0) {
                    return fail();
                }
            }
            int hi = lo;
            if (pos + 1 < src.size() && peek() == '-' && src[pos + 1] != ']') {
                ++pos;
                c = src[pos++];
                hi = static_cast<std::uint8_t>(c);
                if (c == '\\') {
                    if (done()) {
                        return fail();
                    }
                    hi = escaped_byte(src[pos++]);
                }
                if (hi < lo) {
                    return fail();
                }
            }
            add_range(node.set, static_cast<std::uint8_t>(lo), static_cast<std::uint8_t>(hi), fold);
        }
        if (negate) {
            node.set.invert();
        }
        return node;
    }

    Node parse_atom() {
        const char c = src[pos++];
        Node node{.kind = Node::Kind::set};
        switch (c) {
            case '(': {
                if (!done() && peek() == '?') {
                    if (!src.substr(pos).starts_with("?:")) {
                        return fail();
                    }
                    pos += 2;
                }
                Node inner = parse_alt();
                if (done() || peek() != ')') {
                    return fail();
                }
                ++pos;
                return inner;
            }
            case '[':
                --pos;
                return parse_class();
            case '.':
                node.set.invert();
                node.set.words[0] &= ~(1ULL << '\n');
                return node;
            case '^':
                return Node{.kind = Node::Kind::begin};
            case '$':
                return Node{.kind = Node::Kind::end};
            case '*':
            case '+':
            case '?':
            case ')':
                return fail();
            case '\\': {
                if (done()) {
                    return fail();
                }
                const char e = src[pos++];
                if (class_escape(node.set, e)) {
                    return node;
                }
                const int byte = escaped_byte(e);
                if (byte < 0) {
                    return fail();
                }
                add_folded(node.set, static_cast<std::uint8_t>(byte), fold);
                return node;
            }
            default:
                add_folded(node.set, static_cast<std::uint8_t>(c), fold);
                return node;
        }
    }
};

void Regex::emit(const Node& node) {
    if (prog_.size() > k_max_prog) {
        return;
    }
    using Kind = Node::Kind;
    switch (node.kind) {
        case Kind::set:
            prog_.push_back({.op = Op::set, .x = static_cast<std::uint32_t>(sets_.size())});
            sets_.push_back(node.set);
            break;
        case Kind::begin:
            prog_.push_back({.op = Op::begin});
            break;
        case Kind::end:
            prog_.push_back({.op = Op::end});
            break;
        case Kind::cat:
            for (const auto& kid : node.kids) {
                emit(kid);
            }
            break;
        case Kind::alt: {
            std::vector<std::size_t> jumps;
            for (std::size_t i = 0; i < node.kids.size(); ++i) {
                const bool last = i + 1 == node.kids.size();
                const std::size_t split = prog_.size();
                if (!last) {
                    prog_.push_back({.op = Op::split});
                }
                emit(node.kids[i]);
                if (!last) {
                    jumps.push_back(prog_.size());
                    prog_.push_back({.op = Op::jump});
                    prog_[split].x = static_cast<std::uint32_t>(split + 1);
                    prog_[split].y = static_cast<std::uint32_t>(prog_.size());
                }
            }
            for (const auto j : jumps) {
                prog_[j].x = static_cast<std::uint32_t>(prog_.size());
            }
            break;
        }
        case Kind::repeat: {
            const Node& body = node.kids.front();
            for (int i = 0; i < node.min; ++i) {
                emit(body);
            }
            if (node.max == -1) {
                const std::size_t split = prog_.size();
                prog_.push_back({.op = Op::split});
                emit(body);
                prog_.push_back({.op = Op::jump, .x = static_cast<std::uint32_t>(split)});
                prog_[split].x = static_cast<std::uint32_t>(split + 1);
                prog_[split].y = static_cast<std::uint32_t>(prog_.size());
                break;
            }
            std::vector<std::size_t> splits;
            for (int i = node.min; i < node.max; ++i) {
                splits.push_back(prog_.size());
                prog_.push_back({.op = Op::split, .x = static_cast<std::uint32_t>(prog_.size() + 1)});
                emit(body);
            }
            for (const auto s : splits) {
                prog_[s].y = static_cast<std::uint32_t>(prog_.size());
            }
            break;
        }
    }
}

std::optional<Regex> Regex::compile(std::string_view pattern, bool fold_case) {
    Parser parser{.src = pattern, .fold = fold_case};
    const Node root = parser.parse_alt();
    if (!parser.ok || !parser.done()) {
        return std::nullopt;
    }
    Regex re;
    re.emit(root);
    if (re.prog_.size() > k_max_prog) {
        return std::nullopt;
    }
    re.prog_.push_back({.op = Op::match});

    // Literal runs come from the top-level sequence only: anything inside an
    // alternation or a repeat may not be part of a given match.
    std::string run;
    auto flush = [&] {
        if (!run.empty()) {
            re.runs_.push_back(std::move(run));
            run.clear();
        }
    };
    auto walk = [&](this auto&& self, const Node& node) -> void {
        if (node.kind == Node::Kind::cat) {
            for (const auto& kid : node.kids) {
                self(kid);
            }
            return;
        }
        if (node.kind == Node::Kind::begin || node.kind == Node::Kind::end) {
            flush();
            return;
        }
        if (node.kind == Node::Kind::set) {
            for (unsigned c = 0; c < 256; ++c) {
                ByteSet one;
                add_folded(one, static_cast<std::uint8_t>(c), fold_case);
                if (node.set.has(static_cast<std::uint8_t>(c)) && one.words == node.set.words) {
                    const bool upper = c >= 'A' && c <= 'Z';
                    run.push_back(static_cast<char>(upper ? (c | 0x20U) : c));
                    return;
                }
            }
        }
        flush();
    };
    walk(root);
    flush();

    if (re.prog_.front().op == Op::begin) {
        re.anchored_ = true;
        const ByteSet all{.words = {~0ULL, ~0ULL, ~0ULL, ~0ULL}};
        std::vector<std::uint32_t> current;
        std::vector<std::uint32_t> next;
        std::vector<std::uint32_t> mark(re.prog_.size(), 0);
        re.add_thread(current, mark, 1, 0, true, false);
        bool matched = false;
        for (std::size_t i = 0; i < k_prefix; ++i) {
            next.clear();
            for (const auto pc : current) {
                // A text may end at any offset, so "$" can hold at each one.
                const Inst& in = re.prog_[pc];
                matched = matched || in.op == Op::match;
                if (in.op == Op::set) {
                    for (std::size_t w = 0; w < all.words.size(); ++w) {
                        re.prefix_[i].words[w] |= re.sets_[in.x].words[w];
                    }
                    re.add_thread(next, mark, static_cast<std::uint32_t>(i + 2), pc + 1, false, true);
                }
            }
            // Once a match can end, the bytes after it are free.
            if (matched) {
                re.prefix_[i] = all;
            }
            std::swap(current, next);
        }
    }
    return re;
}

void Regex::add_thread(std::vector<std::uint32_t>& list, std::vector<std::uint32_t>& mark, std::uint32_t stamp,
                       std::uint32_t pc, bool at_begin, bool at_end) const {
    if (mark[pc] == stamp) {
        return;
    }
    mark[pc] = stamp;
    const Inst& in = prog_[pc];
    switch (in.op) {
        case Op::jump:
            add_thread(list, mark, stamp, in.x, at_begin, at_end);
            break;
        case Op::split:
            add_thread(list, mark, stamp, in.x, at_begin, at_end);
            add_thread(list, mark, stamp, in.y, at_begin, at_end);
            break;
        case Op::begin:
            if (at_begin) {
                add_thread(list, mark, stamp, pc + 1, at_begin, at_end);
            }
            break;
        case Op::end:
            if (at_end) {
                add_thread(list, mark, stamp, pc + 1, at_begin, at_end);
            }
            break;
        case Op::set:
        case Op::match:
            list.push_back(pc);
            break;
    }
}

std::string Regex::fixed_prefix() const {
    std::string out;
    if (!anchored_) {
        return out;
    }
    for (const auto& set : prefix_) {
        const int n = set.count();
        std::uint8_t byte = 0;
        for (unsigned c = 0; c < 256; ++c) {
            if (set.has(static_cast<std::uint8_t>(c))) {
                byte = static_cast<std::uint8_t>(c);
            }
        }
        // One byte, or the two cases of one letter (the loop keeps the
        // lowercase one, which sorts last).
        if (n != 1 && !(n == 2 && is_alpha(byte) && set.has(byte ^ 0x20U))) {
            return {};
        }
        out.push_back(static_cast<char>(byte));
    }
    return out;
}

bool Regex::search(std::string_view text) const {
    if (!may_match(text)) {
        return false;
    }
    thread_local std::vector<std::uint32_t> current;
    thread_local std::vector<std::uint32_t> next;
    thread_local std::vector<std::uint32_t> mark;
    current.clear();
    mark.assign(prog_.size(), 0);
    std::uint32_t stamp = 0;
    for (std::size_t i = 0; i <= text.size(); ++i) {
        // mark still holds this position's stamp from the step that filled
        // current, so a thread already there is not added twice.
        if (i == 0) {
            ++stamp;
        } else if (anchored_ && current.empty()) {
            return false;
        }
        add_thread(current, mark, stamp, 0, i == 0, i == text.size());
        ++stamp;
        next.clear();
        for (const auto pc : current) {
            const Inst& in = prog_[pc];
            if (in.op == Op::match) {
                return true;
            }
            if (i < text.size() && sets_[in.x].has(static_cast<std::uint8_t>(text[i]))) {
                add_thread(next, mark, stamp, pc + 1, false, i + 1 == text.size());
            }
        }
        std::swap(current, next);
    }
    return false;
}

namespace {

template<typename T>
void put_pod(std::string& out, const T& v) {
    out.append(reinterpret_cast<const char*>(&v), sizeof(v));
}

template<typename T>
bool get_pod(std::string_view& in, T& v) {
    if (in.size() < sizeof(T)) {
        return false;
    }
    std::memcpy(&v, in.data(), sizeof(T));
    in.remove_prefix(sizeof(T));
    return true;
}

} // namespace

void Regex::serialize(std::string& out) const {
    const std::uint32_t nprog = static_cast<std::uint32_t>(prog_.size());
    put_pod(out, nprog);
    for (const auto& inst : prog_) {
        put_pod(out, inst.op);
        put_pod(out, inst.x);
        put_pod(out, inst.y);
    }
    const std::uint32_t nsets = static_cast<std::uint32_t>(sets_.size());
    put_pod(out, nsets);
    for (const auto& s : sets_) {
        put_pod(out, s.words);
    }
    const std::uint32_t nruns = static_cast<std::uint32_t>(runs_.size());
    put_pod(out, nruns);
    for (const auto& r : runs_) {
        const std::uint32_t len = static_cast<std::uint32_t>(r.size());
        put_pod(out, len);
        out.append(r.data(), len);
    }
    for (const auto& p : prefix_) {
        put_pod(out, p.words);
    }
    const std::uint8_t anc = anchored_ ? 1 : 0;
    put_pod(out, anc);
}

std::optional<Regex> Regex::deserialize(std::string_view& in) {
    Regex re;
    std::uint32_t nprog = 0;
    if (!get_pod(in, nprog) || nprog == 0 || nprog > 65536) {
        return std::nullopt;
    }
    re.prog_.resize(nprog);
    for (auto& inst : re.prog_) {
        if (!get_pod(in, inst.op) || !get_pod(in, inst.x) || !get_pod(in, inst.y)) {
            return std::nullopt;
        }
    }
    std::uint32_t nsets = 0;
    if (!get_pod(in, nsets) || nsets > 65536) {
        return std::nullopt;
    }
    re.sets_.resize(nsets);
    for (auto& s : re.sets_) {
        if (!get_pod(in, s.words)) {
            return std::nullopt;
        }
    }
    std::uint32_t nruns = 0;
    if (!get_pod(in, nruns) || nruns > 65536) {
        return std::nullopt;
    }
    re.runs_.resize(nruns);
    for (auto& r : re.runs_) {
        std::uint32_t len = 0;
        if (!get_pod(in, len) || len > 4096 || in.size() < len) {
            return std::nullopt;
        }
        r.assign(in.data(), len);
        in.remove_prefix(len);
    }
    for (auto& p : re.prefix_) {
        if (!get_pod(in, p.words)) {
            return std::nullopt;
        }
    }
    std::uint8_t anc = 0;
    if (!get_pod(in, anc)) {
        return std::nullopt;
    }
    re.anchored_ = anc != 0;
    // Validate instruction references before returning.
    for (const auto& inst : re.prog_) {
        switch (inst.op) {
            case Op::set:
                if (inst.x >= nsets) {
                    return std::nullopt;
                }
                break;
            case Op::jump:
                if (inst.x >= nprog) {
                    return std::nullopt;
                }
                break;
            case Op::split:
                if (inst.x >= nprog || inst.y >= nprog) {
                    return std::nullopt;
                }
                break;
            case Op::begin:
            case Op::end:
            case Op::match:
                break;
            default:
                return std::nullopt;
        }
    }
    return re;
}

} // namespace blockhead

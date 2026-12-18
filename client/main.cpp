#include "api_client.h"
#include "crypto.h"
#include "keystore.h"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

void print_usage(const char *prog) {
    std::cout
        << "Su dung: " << prog << " [--server http://<ip>:<port>] [--host <host>] [--port <port>] <lenh> [tham so]\n\n"
        << "Cac lenh:\n"
        << "  register <user> [--pw <pw>]                 Dang ky tai khoan & luu khoa X25519\n"
        << "  login <user> [--pw <pw>]                    Dang nhap & luu phien JWT\n"
        << "  list                                        Xem danh sach ghi chu\n"
        << "  upload <path> [--pw <pw>]                   Ma hoa & tai ghi chu len server\n"
        << "  download <id> <out_path> [--pw <pw>]        Tai ve & giai ma ghi chu\n"
        << "  delete <id>                                 Xoa ghi chu\n"
        << "  share-link <id> [--expires <s>] [--views <n>] [--auth] [--pw <pw>]\n"
        << "                                              Tao link chia se co han\n"
        << "  open-link <url> <out_path> [--pw <pw>]      Mo link chia se (cong khai hoac E2E)\n"
        << "  share-e2e <id> <recipient> [--expires <s>] [--views <n>] [--pw <pw>]\n"
        << "                                              Chia se E2E cho nguoi dung\n"
        << "  receive-e2e <url> <out_path> [--pw <pw>]    Nhan & giai ma chia se E2E\n"
        << "  unshare <share_id>                          Huy link chia se\n";
}

std::string get_password(const std::optional<std::string> &pw_arg) {
    if (pw_arg.has_value()) return *pw_arg;
    std::cerr << "Mat khau: " << std::flush;
    std::string pw;
    std::getline(std::cin, pw);
    return pw;
}

bool parse_i64(const std::string &s, int64_t &out) {
    try {
        size_t idx = 0;
        long long v = std::stoll(s, &idx, 10);
        if (idx != s.size()) return false;
        out = static_cast<int64_t>(v);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_int(const std::string &s, int &out) {
    int64_t v = 0;
    if (!parse_i64(s, v) || v < 0 || v > 2147483647LL) return false;
    out = static_cast<int>(v);
    return true;
}

bool parse_server_url(const std::string &url, std::string &host_out, int &port_out) {
    std::string s = url;
    const std::string prefix = "http://";
    if (s.compare(0, prefix.size(), prefix) == 0) {
        s = s.substr(prefix.size());
    } else if (s.find("://") != std::string::npos) {
        return false; // Khong ho tro scheme khac http://
    }
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (s.empty() || s.find('/') != std::string::npos) return false;

    if (s.front() == '[') {
        size_t close = s.find(']');
        if (close == std::string::npos || close == 1) return false;
        std::string h = s.substr(1, close - 1);
        std::string rest = s.substr(close + 1);
        if (rest.empty()) {
            host_out = h;
            port_out = 80;
            return true;
        }
        int p = 0;
        if (rest.front() != ':' || !parse_int(rest.substr(1), p) || p < 1 || p > 65535) return false;
        host_out = h;
        port_out = p;
        return true;
    }

    size_t colon = s.find(':');
    if (colon == std::string::npos) {
        host_out = s;
        port_out = 80;
        return true;
    }
    if (s.find(':', colon + 1) != std::string::npos) return false;
    std::string h = s.substr(0, colon);
    int p = 0;
    if (h.empty() || !parse_int(s.substr(colon + 1), p) || p < 1 || p > 65535) return false;
    host_out = h;
    port_out = p;
    return true;
}

bool load_session_into(ApiClient &cli, std::string *user_out = nullptr) {
    auto sess = session_load();
    if (!sess) {
        std::cerr << "Loi: chua dang nhap (khong tim thay phien). Hay chay 'login' truoc.\n";
        return false;
    }
    cli.set_session(sess->first, sess->second);
    if (user_out) *user_out = sess->first;
    return true;
}

} // namespace

int main(int argc, char *argv[]) {
    std::string host = "127.0.0.1";
    int port = 8080;
    if (const char *es = std::getenv("NOTES_SERVER"); es && *es) {
        if (!parse_server_url(es, host, port)) {
            std::cerr << "Loi: NOTES_SERVER khong hop le\n";
            return 1;
        }
    }
    if (const char *eh = std::getenv("NOTES_HOST"); eh && *eh) host = eh;
    if (const char *ep = std::getenv("NOTES_PORT"); ep && *ep) {
        int p = 0;
        if (parse_int(ep, p) && p >= 1 && p <= 65535) port = p;
    }

    int i = 1;
    while (i < argc) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg == "--server" && i + 1 < argc) {
            if (!parse_server_url(argv[++i], host, port)) {
                std::cerr << "Loi: --server khong hop le (vi du: http://127.0.0.1:8080)\n";
                return 1;
            }
            ++i;
        } else if (arg == "--host" && i + 1 < argc) {
            host = argv[++i];
            ++i;
        } else if (arg == "--port" && i + 1 < argc) {
            int p = 0;
            if (!parse_int(argv[++i], p) || p < 1 || p > 65535) {
                std::cerr << "Loi: port khong hop le\n";
                return 1;
            }
            port = p;
            ++i;
        } else {
            break;
        }
    }

    if (i >= argc) {
        print_usage(argv[0]);
        return 1;
    }

    std::string cmd = argv[i++];

    // Tach cac tuy chon chung --pw, --expires, --views, --auth va doi so vi tri
    std::vector<std::string> pos;
    std::optional<std::string> pw_opt;
    int64_t expires_in = 3600;
    int max_views = 0;
    bool require_auth = false;

    while (i < argc) {
        std::string a = argv[i++];
        if (a == "--pw" && i < argc) {
            pw_opt = argv[i++];
        } else if (a == "--expires" && i < argc) {
            if (!parse_i64(argv[i++], expires_in) || expires_in <= 0) {
                std::cerr << "Loi: --expires phai la so nguyen duong\n";
                return 1;
            }
        } else if (a == "--views" && i < argc) {
            if (!parse_int(argv[i++], max_views)) {
                std::cerr << "Loi: --views khong hop le\n";
                return 1;
            }
        } else if (a == "--server" && i < argc) {
            if (!parse_server_url(argv[i++], host, port)) {
                std::cerr << "Loi: --server khong hop le (vi du: http://127.0.0.1:8080)\n";
                return 1;
            }
        } else if (a == "--host" && i < argc) {
            host = argv[i++];
        } else if (a == "--port" && i < argc) {
            if (!parse_int(argv[i++], port) || port < 1 || port > 65535) {
                std::cerr << "Loi: port khong hop le\n";
                return 1;
            }
        } else if (a == "--auth") {
            require_auth = true;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "Loi: tuy chon khong hop le: " << a << "\n";
            return 1;
        } else {
            pos.push_back(std::move(a));
        }
    }

    ApiClient cli(host, port);

    if (cmd == "register") {
        if (pos.size() != 1) {
            std::cerr << "Dung: register <user> [--pw <pw>]\n";
            return 1;
        }
        std::string user = pos[0];
        std::string pw = get_password(pw_opt);
        Bytes x25519_priv;
        if (!cli.register_user(user, pw, x25519_priv)) {
            std::cerr << "Dang ky that bai: " << cli.last_error << "\n";
            return 1;
        }
        crypto::UserKeys keys = crypto::derive_user_keys(user, pw);
        crypto::wipe(keys.auth_key);
        bool saved = keystore_save(user, keys.master_key, x25519_priv);
        crypto::wipe(keys.master_key);
        crypto::wipe(x25519_priv);
        if (!saved) {
            std::cerr << "Dang ky thanh cong nhung luu khoa cuc bo that bai\n";
            return 1;
        }
        std::cout << "Dang ky thanh cong cho '" << user << "'\n";
        return 0;
    }

    if (cmd == "login") {
        if (pos.size() != 1) {
            std::cerr << "Dung: login <user> [--pw <pw>]\n";
            return 1;
        }
        std::string user = pos[0];
        std::string pw = get_password(pw_opt);
        if (!cli.login(user, pw)) {
            std::cerr << "Dang nhap that bai: " << cli.last_error << "\n";
            return 1;
        }
        if (!session_save(user, cli.token())) {
            std::cerr << "Dang nhap thanh cong nhung luu phien that bai\n";
            return 1;
        }
        std::cout << "Dang nhap thanh cong: " << user << "\n";
        return 0;
    }

    if (cmd == "list") {
        if (!load_session_into(cli)) return 1;
        auto notes = cli.list();
        if (!notes) {
            std::cerr << "Lay danh sach that bai: " << cli.last_error << "\n";
            return 1;
        }
        if (notes->empty()) {
            std::cout << "(Khong co ghi chu nao)\n";
            return 0;
        }
        for (const auto &n : *notes) {
            std::cout << n.id << "\t" << n.filename << "\t" << n.created_at << "\n";
        }
        return 0;
    }

    if (cmd == "upload") {
        if (pos.size() != 1) {
            std::cerr << "Dung: upload <path> [--pw <pw>]\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        cli.unlock(get_password(pw_opt));
        int64_t note_id = 0;
        if (!cli.upload(pos[0], note_id)) {
            std::cerr << "Upload that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << "Upload thanh cong. note_id=" << note_id << "\n";
        return 0;
    }

    if (cmd == "download") {
        if (pos.size() != 2) {
            std::cerr << "Dung: download <id> <out_path> [--pw <pw>]\n";
            return 1;
        }
        int64_t note_id = 0;
        if (!parse_i64(pos[0], note_id)) {
            std::cerr << "Loi: note_id khong hop le\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        cli.unlock(get_password(pw_opt));
        if (!cli.download(note_id, pos[1])) {
            std::cerr << "Download that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << "Da giai ma va luu vao: " << pos[1] << "\n";
        return 0;
    }

    if (cmd == "delete" || cmd == "remove") {
        if (pos.size() != 1) {
            std::cerr << "Dung: " << cmd << " <id>\n";
            return 1;
        }
        int64_t note_id = 0;
        if (!parse_i64(pos[0], note_id)) {
            std::cerr << "Loi: note_id khong hop le\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        if (!cli.remove(note_id)) {
            std::cerr << "Xoa that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << "Da xoa ghi chu " << note_id << "\n";
        return 0;
    }

    if (cmd == "share-link") {
        if (pos.size() != 1) {
            std::cerr << "Dung: share-link <id> [--expires <s>] [--views <n>] [--auth] [--pw <pw>]\n";
            return 1;
        }
        int64_t note_id = 0;
        if (!parse_i64(pos[0], note_id)) {
            std::cerr << "Loi: note_id khong hop le\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        cli.unlock(get_password(pw_opt));
        auto url = cli.share_link(note_id, expires_in, max_views, require_auth);
        if (!url) {
            std::cerr << "Tao link chia se that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << *url << "\n";
        return 0;
    }

    if (cmd == "share-e2e" || cmd == "share-to") {
        if (pos.size() != 2) {
            std::cerr << "Dung: " << cmd << " <id> <recipient> [--expires <s>] [--views <n>] [--pw <pw>]\n";
            return 1;
        }
        int64_t note_id = 0;
        if (!parse_i64(pos[0], note_id)) {
            std::cerr << "Loi: note_id khong hop le\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        cli.unlock(get_password(pw_opt));
        auto url = cli.share_to(note_id, pos[1], expires_in, max_views);
        if (!url) {
            std::cerr << "Chia se E2E that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << *url << "\n";
        return 0;
    }

    if (cmd == "open-link" || cmd == "receive-e2e" || cmd == "open") {
        if (pos.size() != 2) {
            std::cerr << "Dung: " << cmd << " <url> <out_path> [--pw <pw>]\n";
            return 1;
        }
        std::string uh, utok, ukey;
        int up = 0;
        if (!parse_share_url(pos[0], uh, up, utok, ukey)) {
            std::cerr << "Loi: link chia se khong hop le\n";
            return 1;
        }

        // Nap phien neu co (can cho link require_auth hoac link E2E)
        std::string user;
        if (auto sess = session_load()) {
            cli.set_session(sess->first, sess->second);
            user = sess->first;
        }

        if (!ukey.empty()) {
            if (!cli.open(pos[0], pos[1], nullptr)) {
                std::cerr << "Mo link that bai: " << cli.last_error << "\n";
                return 1;
            }
        } else {
            if (user.empty()) {
                std::cerr << "Loi: link E2E yeu cau dang nhap truoc\n";
                return 1;
            }
            std::string pw = get_password(pw_opt);
            crypto::UserKeys keys = crypto::derive_user_keys(user, pw);
            crypto::wipe(keys.auth_key);
            auto priv = keystore_load(user, keys.master_key);
            crypto::wipe(keys.master_key);
            if (!priv) {
                std::cerr << "Loi: khong mo duoc khoa bi mat X25519 (sai mat khau hoac thieu file .key)\n";
                return 1;
            }
            bool ok = cli.open(pos[0], pos[1], &(*priv));
            crypto::wipe(*priv);
            if (!ok) {
                std::cerr << "Mo link E2E that bai: " << cli.last_error << "\n";
                return 1;
            }
        }
        std::cout << "Da giai ma va luu vao: " << pos[1] << "\n";
        return 0;
    }

    if (cmd == "unshare") {
        if (pos.size() != 1) {
            std::cerr << "Dung: unshare <share_id>\n";
            return 1;
        }
        int64_t share_id = 0;
        if (!parse_i64(pos[0], share_id)) {
            std::cerr << "Loi: share_id khong hop le\n";
            return 1;
        }
        if (!load_session_into(cli)) return 1;
        if (!cli.unshare(share_id)) {
            std::cerr << "Huy chia se that bai: " << cli.last_error << "\n";
            return 1;
        }
        std::cout << "Da huy chia se " << share_id << "\n";
        return 0;
    }

    std::cerr << "Loi: lenh khong hop le: " << cmd << "\n";
    print_usage(argv[0]);
    return 1;
}

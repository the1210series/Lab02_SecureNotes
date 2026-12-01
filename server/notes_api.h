#pragma once
#include "auth.h"
#include "db.h"
#include <atomic>
#include <thread>
namespace httplib { class Server; }

void register_routes(httplib::Server &svr, Db &db, const AuthConfig &cfg);
std::thread start_cleanup(Db &db, std::atomic<bool> &stop, int interval_sec = 30);

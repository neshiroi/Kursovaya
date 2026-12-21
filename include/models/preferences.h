#pragma once
#include "storage/record_manager.h"

struct Preferences {
    bool light = false;
    bool list = false;
    int timeout = 300;
    RecordManager::Order order = RecordManager::Order::Manual;
    int clipboardSeconds = 30;
    bool hidden = false;
    int size = 1;
    OtpType defaultType = OtpType::TOTP;
    bool minimize = false;
    bool operator==(const Preferences &other) const {
        return light == other.light && list == other.list && timeout == other.timeout && order == other.order
            && clipboardSeconds == other.clipboardSeconds && hidden == other.hidden
            && size == other.size && defaultType == other.defaultType && minimize == other.minimize;
    }
};

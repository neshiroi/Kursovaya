cmake_minimum_required(VERSION 3.16)

project(KeyForgeAuthenticator VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Concurrent Sql DBus)
find_package(OpenSSL REQUIRED)

add_library(keyforge_database STATIC
    src/database/database_connection.cpp
    src/database/migration_runner.cpp
)
target_include_directories(keyforge_database PUBLIC include)
target_link_libraries(keyforge_database PUBLIC Qt6::Core Qt6::Sql)
qt_add_resources(keyforge_database keyforge_migrations
    PREFIX "/keyforge"
    BASE "database"
    FILES database/migrations/001_initial_schema.sql
          database/migrations/002_vault_security.sql
          database/migrations/003_accounts.sql
          database/migrations/004_account_view.sql
          database/migrations/005_preferences_history.sql
          database/migrations/006_profiles_categories.sql
)

add_library(keyforge_core STATIC
    src/core/otp.cpp
    src/core/secret_generator.cpp
    src/core/secret_cipher.cpp
    src/auth/key_manager.cpp
    src/auth/password_change.cpp
    src/auth/password_hasher.cpp
    src/auth/auth_manager.cpp
    src/storage/file_repository.cpp
    src/storage/record_manager.cpp
)
target_include_directories(keyforge_core PUBLIC include)
target_link_libraries(keyforge_core PUBLIC Qt6::Core OpenSSL::Crypto PRIVATE Qt6::Concurrent)

add_library(keyforge_vault STATIC
    src/database/vault_repository.cpp
    src/auth/vault_session.cpp
    src/database/postgres_repository.cpp
    src/database/migration_service.cpp
    src/storage/backup_manager.cpp
)
target_link_libraries(keyforge_vault PUBLIC keyforge_database keyforge_core PRIVATE Qt6::Concurrent)

find_path(ZXING_INCLUDE_DIR ZXing/ReaderOptions.h)
find_path(QRENCODE_INCLUDE_DIR qrencode.h)
find_library(ZXING_LIBRARY ZXing)
find_library(QRENCODE_LIBRARY qrencode)
if(NOT ZXING_INCLUDE_DIR OR NOT QRENCODE_INCLUDE_DIR OR NOT ZXING_LIBRARY OR NOT QRENCODE_LIBRARY)
    message(FATAL_ERROR "Install ZXing-C++ 2.2 and libqrencode development packages")
endif()
add_library(keyforge_qr STATIC src/core/qr_manager.cpp src/core/otpauth_parser.cpp)
target_include_directories(keyforge_qr SYSTEM PRIVATE ${ZXING_INCLUDE_DIR} ${QRENCODE_INCLUDE_DIR})
target_link_libraries(keyforge_qr PUBLIC keyforge_database keyforge_core Qt6::Gui PRIVATE ${ZXING_LIBRARY} ${QRENCODE_LIBRARY})

qt_add_resources(ui_resources resources/resources.qrc)
add_library(keyforge_widgets STATIC
    ${ui_resources}
    include/ui/session_monitor.h
    src/ui/session_monitor.cpp
    src/ui/application.cpp
    src/ui/backup_dialog.cpp
    src/ui/clipboard_manager.cpp
    src/ui/theme.cpp
    src/ui/account_cards.cpp
    src/ui/settings_dialog.cpp
    src/ui/dashboard.cpp
    src/ui/auth_dialog.cpp
    src/ui/add_account_dialog.cpp
)
target_compile_definitions(keyforge_widgets PRIVATE KEYFORGE_VERSION="${PROJECT_VERSION}")
target_link_libraries(keyforge_widgets PUBLIC keyforge_vault keyforge_qr Qt6::Widgets Qt6::DBus PRIVATE Qt6::Concurrent)

add_executable(keyforge src/main.cpp)
target_link_libraries(keyforge PRIVATE keyforge_widgets)

add_library(keyforge_stand STATIC src/ui/commission.cpp)
target_link_libraries(keyforge_stand PUBLIC keyforge_widgets PRIVATE Qt6::Concurrent)
qt_add_resources(keyforge_stand commission_sql PREFIX "/commission" FILES database/setup.sql)
add_executable(keyforge_commission src/main.cpp)
target_compile_definitions(keyforge_commission PRIVATE KEYFORGE_COMMISSION)
target_link_libraries(keyforge_commission PRIVATE keyforge_stand)

function(desktop_entry filename label binary)
    configure_file(KeyForge.desktop.in "${filename}.desktop" @ONLY)
endfunction()
desktop_entry(KeyForge Authenticator keyforge)
desktop_entry(KeyForge-Commission "для комиссии" keyforge_commission)

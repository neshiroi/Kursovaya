#include "core/otpauth_parser.h"
#include "core/otp.h"
#include "database/database_connection.h"
#include "storage/record_manager.h"
#include <QScopeGuard>
#include <QSet>
#include <QUrl>

namespace {
bool validText(QStringView text)
{
    for (const auto ch : text)
        if (ch.category()==QChar::Other_Control || ch.category()==QChar::Other_Format || ch==QChar::LineSeparator
            || ch==QChar::ParagraphSeparator) return false;
    return true;
}

bool decode(QByteArrayView bytes, QString &value)
{
    auto raw = QByteArray::fromPercentEncoding(bytes.toByteArray());
    const auto wipe = qScopeGuard([&] { clearSensitive(raw); });
    if (raw.isEmpty() || !raw.isValidUtf8()) return false;
    value = QString::fromUtf8(raw);
    return validText(value);
}

bool hex(char c)
{
    return (c>='0' && c<='9') || (c>='a' && c<='f') || (c>='A' && c<='F');
}
}

bool OtpAuth::parse(QByteArrayView uri, OtpImport &result, QString &error)
{
    result.clear();
    error = "Нужна ссылка настройки TOTP или HOTP.";
    if (!uri.startsWith("otpauth://")) return false;
    error = "Повреждённая ссылка настройки.";
    if (uri.size()>4096 || uri.contains('#')) return false;
    for (qsizetype i=0; i<uri.size(); ++i) {
        if (static_cast<unsigned char>(uri[i])<=32 || uri[i]==127) return false;
        if (uri[i]=='%' && (i+2>=uri.size() || !hex(uri[i+1]) || !hex(uri[i+2]))) return false;
    }
    uri = uri.sliced(10);
    const bool hotp = uri.startsWith("hotp/");
    if (!hotp && !uri.startsWith("totp/")) {
        error = "Поддерживаются только отдельные TOTP и HOTP.";
        return false;
    }
    uri = uri.sliced(5);
    const auto split = uri.indexOf('?');
    QString label, issuer, secret;
    const auto cleanup = qScopeGuard([&] { clearSensitive(secret); });
    if (split<=0 || uri.first(split).contains('/') || !decode(uri.first(split),label)) return false;
    uri = uri.sliced(split+1);
    QSet<QByteArray> seen;
    OtpProfile profile;
    quint64 counter = 0;
    while (true) {
        const auto end = uri.indexOf('&');
        const auto field = end<0 ? uri : uri.first(end);
        const auto pos = field.indexOf('=');
        QString value;
        const auto wipe = qScopeGuard([&] { clearSensitive(value); });
        if (pos<=0 || !decode(field.sliced(pos+1),value)) return false;
        const auto key = field.first(pos).toByteArray().toLower();
        if (seen.contains(key)) {
            error = "Неоднозначная ссылка. Параметр повторяется.";
            return false;
        }
        seen.insert(key);
        if (key=="secret") secret.swap(value);
        else if (key=="issuer") issuer = value.trimmed();
        else if (key=="counter" && hotp) {
            const auto next = DatabaseConnection::parseCounter(value);
            if (!next) {
                error = "Счётчик HOTP должен быть целым числом от 0 до 18446744073709551615.";
                return false;
            }
            counter = *next;
        } else if (key=="algorithm") {
            if (!profile.setName(value.toUpper())) {
                error = "Алгоритм не поддерживается. Выберите SHA-1, SHA-256 или SHA-512.";
                return false;
            }
        } else if (key=="digits" && (value=="6" || value=="8")) {
            profile.digits = value.toInt();
        } else if (key=="period" && !hotp && (value=="30" || value=="60")) {
            profile.period = value.toInt();
        } else {
            error = "Нужны SHA-1, SHA-256 или SHA-512, 6 или 8 цифр, период TOTP 30 или 60 секунд либо счётчик HOTP.";
            return false;
        }
        if (end<0) break;
        uri = uri.sliced(end+1);
    }
    if (hotp && !seen.contains("counter")) {
        error = "Отсутствует счётчик HOTP.";
        return false;
    }
    const auto colon = label.indexOf(':');
    const auto prefix = colon<0 ? QString() : label.left(colon).trimmed();
    const auto login = label.mid(colon+1).trimmed();
    if (label.count(':')>1 || (colon>=0 && prefix.isEmpty()) || login.isEmpty() || issuer.contains(':')
        || (seen.contains("issuer") && (issuer.isEmpty() || (!prefix.isEmpty() && prefix!=issuer)))) {
        error = "Неоднозначная метка. Проверьте сервис и логин.";
        return false;
    }
    const auto service = issuer.isEmpty() ? prefix : issuer;
    const auto type = hotp ? OtpType::HOTP : OtpType::TOTP;
    if (!RecordManager::validateFields(service.isEmpty() ? QString("-") : service,login,type,&error)
        || !RecordManager::validateOtpSecret(secret,&error)) return false;
    result.row = {0,service,login,type,counter};
    result.row.profile = profile;
    secret.swap(result.secret);
    error.clear();
    return true;
}

QByteArray OtpAuth::encode(const AccountSummary &row, QByteArrayView secret, QString &error)
{
    error = "Проверьте сервис, логин и ключ. Для QR нужны заполненные поля без двоеточий и поддерживаемый ключ.";
    if (!row.profile.valid(row.type) || !RecordManager::validateFields(row.service,row.username,row.type) || !validText(row.service)
        || !validText(row.username) || row.service.contains(':') || row.username.contains(':')) return {};
    auto text = QString::fromLatin1(secret);
    QByteArray raw;
    QString normalized;
    const auto wipe = qScopeGuard([&] { clearSensitive(text); clearSensitive(raw); clearSensitive(normalized); });
    if (!Otp::decodeBase32(text,raw,row.imported ? Otp::SecretFormat::LegacyFile : Otp::SecretFormat::Strict)) return {};
    normalized = Otp::encodeBase32(raw);
    if (!RecordManager::validateOtpSecret(normalized)) return {};
    const auto service = QUrl::toPercentEncoding(row.service);
    const bool hotp = row.type==OtpType::HOTP;
    QByteArray uri(hotp ? "otpauth://hotp/" : "otpauth://totp/");
    uri.reserve(768);
    uri += service + ":" + QUrl::toPercentEncoding(row.username) + "?issuer=" + service;
    uri += "&algorithm="+row.profile.name().toLatin1()+"&digits="+QByteArray::number(row.profile.digits);
    uri += hotp ? "&counter="+QByteArray::number(quint64(row.counter)) : "&period="+QByteArray::number(row.profile.period);
    uri += "&secret=";
    for (auto ch : std::as_const(normalized)) uri.append(ch.toLatin1());
    error.clear();
    return uri;
}

#include "storage/backup_manager.h"
#include "auth/password_policy.h"
#include "auth/password_hasher.h"
#include "core/secret_cipher.h"
#include "core/otp.h"
#include <QCryptographicHash>
#include <QDataStream>
#include <QFileInfo>
#include <QTemporaryFile>
#include <QScopeGuard>
#include <openssl/rand.h>
#include <unistd.h>
#include <fcntl.h>

namespace {
const QByteArray oldMagic("KeyForge/backup/v2");
const QByteArray magic("KeyForge/backup/v3");
constexpr int limit = 8 * 1024 * 1024;

bool valid(const Backup::Entry &entry)
{
    const auto &a = entry.row;
    if (a.service.contains(QChar::Null) || a.username.contains(QChar::Null)
        || a.service.trimmed().isEmpty() || (!a.imported && a.username.trimmed().isEmpty())
        || a.service.toUtf8().size() >= 64 || a.username.toUtf8().size() >= 64
        || entry.secret.isEmpty() || entry.secret.size()>128 || !a.profile.valid(a.type))
        return false;
    QString text = QString::fromLatin1(entry.secret);
    QByteArray raw;
    const auto wipe = qScopeGuard([&] { clearSensitive(text); clearSensitive(raw); });
    return a.imported ? Otp::decodeBase32(text,raw,Otp::SecretFormat::LegacyFile) : Otp::isValidNewSecret(text);
}

bool pack(const Backup::Data &data, QByteArray &plain)
{
    if (data.entries.size() > Backup::MaxRows || (!data.settings && data.entries.empty())) return false;
    if (data.categories.size()>4096) return false;
    plain.reserve(64 + data.categories.size()*64 + static_cast<qsizetype>(data.entries.size()) * 288);
    QDataStream out(&plain,QIODevice::WriteOnly);
    out.setVersion(QDataStream::Qt_6_0);
    out << quint8(data.settings.has_value());
    if (data.settings) {
        const auto &p = *data.settings;
        out << quint8(p.light) << quint8(p.list) << qint32(p.timeout) << quint8(p.order)
            << qint32(p.clipboardSeconds) << quint8(p.hidden) << quint8(p.size)
            << quint8(p.defaultType) << quint8(p.minimize);
    }
    out << quint16(data.categories.size());
    QHash<QString,quint16> indexes;
    for (const auto &name : data.categories) {
        if (!RecordManager::validCategory(name) || indexes.contains(name)) return false;
        const auto bytes = name.toUtf8();
        out << quint8(bytes.size());
        out.writeRawData(bytes.constData(),static_cast<int>(bytes.size()));
        indexes.insert(name,static_cast<quint16>(indexes.size()+1));
    }
    out << quint32(data.entries.size());
    for (const auto &entry : data.entries) {
        if (!valid(entry)) return false;
        const auto &a = entry.row;
        out << quint8(a.type) << quint64(a.counter) << quint8(a.favorite) << quint8(a.imported);
        const auto field = [&](const QByteArray &bytes) {
            out << quint8(bytes.size());
            out.writeRawData(bytes.constData(),static_cast<int>(bytes.size()));
        };
        field(a.service.toUtf8());
        field(a.username.toUtf8());
        field(entry.secret);
        if (!a.category.isEmpty() && !indexes.contains(a.category)) return false;
        out << quint8(a.profile.algorithm) << quint8(a.profile.digits) << quint8(a.profile.period)
            << indexes.value(a.category);
    }
    return out.status() == QDataStream::Ok;
}

bool unpack(const QByteArray &plain, Backup::Data &data, bool legacy)
{
    QDataStream in(plain);
    in.setVersion(QDataStream::Qt_6_0);
    quint8 full = 0;
    in >> full;
    if (full > 1) return false;
    if (full) {
        quint8 light{}, list{}, order{}, hidden{}, size{}, type{}, minimize{};
        qint32 timeout{}, clipboard{};
        in >> light >> list >> timeout >> order >> clipboard >> hidden >> size >> type >> minimize;
        if (light>1 || list>1 || timeout<0 || timeout>86400 || order>3 || clipboard<0 || clipboard>3600
            || hidden>1 || size>2 || type>1 || minimize>1) return false;
        data.settings = Preferences{bool(light),bool(list),timeout,RecordManager::Order(order),
                                    clipboard,bool(hidden),size,OtpType(type),bool(minimize)};
    }
    if (!legacy) {
        quint16 categories{};
        in >> categories;
        if (categories>4096) return false;
        for (int i=0; i<categories; ++i) {
            quint8 len{};
            in >> len;
            if (!len || len>63) return false;
            QByteArray bytes(len,Qt::Uninitialized);
            if (in.readRawData(bytes.data(),len)!=len || !bytes.isValidUtf8()) return false;
            const auto name = QString::fromUtf8(bytes);
            if (!RecordManager::validCategory(name) || data.categories.contains(name,Qt::CaseInsensitive)) return false;
            data.categories.append(name);
        }
    }
    quint32 count{};
    in >> count;
    if (count > Backup::MaxRows || (!full && !count)) return false;
    data.entries.resize(count);
    for (auto &entry : data.entries) {
        quint8 type{}, favorite{}, imported{};
        quint64 counter{};
        in >> type >> counter >> favorite >> imported;
        const auto field = [&](QByteArray &bytes,int maximum=63) {
            quint8 len{};
            in >> len;
            if (len>maximum) return false;
            bytes.resize(len);
            return in.readRawData(bytes.data(),len) == len;
        };
        QByteArray service, user;
        if (type>1 || favorite>1 || imported>1 || !field(service) || !field(user)
            || !field(entry.secret,legacy ? 63 : 128) || !service.isValidUtf8() || !user.isValidUtf8()) return false;
        entry.row = {0,QString::fromUtf8(service),QString::fromUtf8(user),OtpType(type),counter};
        entry.row.imported = imported;
        if (!legacy) {
            quint8 algorithm{}, digits{}, period{};
            quint16 category{};
            in >> algorithm >> digits >> period >> category;
            if (category>data.categories.size()) return false;
            if (category) entry.row.category = data.categories.at(category-1);
            entry.row.profile = {OtpAlgorithm(algorithm),digits,period};
        }
        entry.row.favorite = favorite;
        if (!valid(entry)) return false;
    }
    return in.status() == QDataStream::Ok && in.atEnd();
}
}

bool Backup::save(const QString &path, const QString &password, const Data &data,
                  const Active &active, QString &error)
{
    if (!PasswordPolicy::validate(password,&error)) return false;
    error = "Не удалось создать копию. Проверьте данные и состояние сеанса.";
    QByteArray plain;
    const auto wipe = qScopeGuard([&] { clearSensitive(plain); });
    QByteArray salt(KdfParameters::SaltSize,Qt::Uninitialized);
    VaultPasswordKeys keys;
    if (!active() || !pack(data,plain) || RAND_bytes(reinterpret_cast<unsigned char *>(salt.data()),32)!=1
        || !PasswordHasher::deriveVaultKeys(password,salt,{},keys) || !active()) return false;
    QByteArray header = magic;
    QDataStream out(&header,QIODevice::Append);
    out << quint32(KdfParameters::Version) << quint32(KdfParameters::MinIterations);
    header += salt;
    const auto sealed = SecretCipher::encryptOnce(keys.wrappingKey,plain,header,0);
    if (!sealed) return false;
    clearSensitive(plain);
    const auto bytes = header + sealed->nonce + sealed->authTag + sealed->ciphertext;
    error = "Не удалось записать копию. Выберите новое имя файла и проверьте права и свободное место.";
    const auto folder = QFileInfo(path).absolutePath();
    QTemporaryFile file(folder + "/.keyforge-XXXXXX");
    if (!file.open() || file.write(bytes)!=bytes.size() || !file.flush() || fsync(file.handle())!=0
        || !active() || ::link(QFile::encodeName(file.fileName()).constData(),QFile::encodeName(path).constData())!=0)
        return false;
    const int fd = ::open(QFile::encodeName(folder).constData(),O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    const bool synced = fd>=0 && fsync(fd)==0;
    if (fd>=0) ::close(fd);
    error = synced ? QString() : "Файл создан, но запись каталога не подтверждена. Проверьте копию.";
    return synced;
}

bool Backup::open(const QString &path, const QString &password, Data &data, QByteArray &digest, QString &error)
{
    data = {};
    digest.clear();
    error = "Файл недоступен или превышает 8 МБ.";
    QFile file(path);
    if (!QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly) || file.size()>limit) return false;
    const auto bytes = file.read(limit+1);
    if (bytes.size()>limit || file.error()!=QFile::NoError || !file.atEnd()) return false;
    if (bytes.startsWith("KeyForge/files/v1")) {
        error = "Это архив прежнего файлового хранилища версии 1. Нужна переносимая копия версии 2 или 3.";
        return false;
    }
    error = "Формат или версия копии не поддерживается.";
    const auto length = magic.size()+8+KdfParameters::SaltSize;
    if ((!bytes.startsWith(magic) && !bytes.startsWith(oldMagic)) || bytes.size()<=length+28) return false;
    QDataStream in(bytes.mid(magic.size(),8));
    quint32 version{}, iterations{};
    in >> version >> iterations;
    if (version!=KdfParameters::Version || iterations!=KdfParameters::MinIterations) return false;
    const auto header = bytes.left(length);
    EncryptedData encrypted{bytes.mid(length+28),bytes.mid(length,12),bytes.mid(length+12,16)};
    VaultPasswordKeys keys;
    QByteArray plain;
    const auto wipe = qScopeGuard([&] { clearSensitive(plain); });
    error = "Неверный пароль или копия повреждена.";
    Data result;
    if (!PasswordHasher::deriveVaultKeys(password,header.right(32),{},keys)
        || !SecretCipher::decrypt(keys.wrappingKey,encrypted,header,plain) || !unpack(plain,result,bytes.startsWith(oldMagic))) return false;
    data = std::move(result);
    digest = QCryptographicHash::hash(bytes,QCryptographicHash::Sha256);
    error.clear();
    return true;
}

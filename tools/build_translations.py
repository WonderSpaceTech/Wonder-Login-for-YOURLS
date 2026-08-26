#!/usr/bin/env python3
"""Build deterministic PO and MO catalogs for Wonder Login for YOURLS."""

from __future__ import annotations

import re
import struct
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TRANSLATIONS_DIR = ROOT / "translations"
DOMAIN = "wonder-login-for-yourls"

MESSAGES = [
    "%d failed login attempts",
    "A temporary secret was generated. Verify it within 10 minutes. TOTP remains disabled until verification succeeds.",
    "Actions",
    "Add lock",
    "All",
    "All logs",
    "All times are recorded in UTC. An allowlist bypasses only blocklists and locks of the same type; TOTP is always enforced.",
    "Authentication or recovery code (required when TOTP is enabled)",
    "Automatic lockout and logging policy",
    "Automatically lock IP addresses",
    "Automatically lock users",
    "Could not create a TOTP secret. Confirm that the user exists and PHP supports Sodium or OpenSSL.",
    "Current locks",
    "Current six-digit code",
    "Delete",
    "Delete the selected logs? This cannot be undone.",
    "Deleted %d log entries older than the retention period.",
    "Deleted %d login log entries.",
    "Detection window (minutes)",
    "Disable TOTP",
    "Disable TOTP for this user?",
    "Each recovery code can be used once. Store them in a password manager or another secure offline location.",
    "Enabled at (UTC)",
    "Enter the secret below, or open the link on a device that supports otpauth links.",
    "Expires",
    "Failed",
    "Failed logs",
    "Failed only",
    "Failed-attempt threshold",
    "Filter",
    "From date",
    "Generate or replace TOTP secret",
    "In your authenticator, choose manual key entry and select the time-based type.",
    "Invalid lock target. Manual IP locks accept one address only.",
    "Invalid TOTP or recovery code",
    "Invalid username or password",
    "IP (exact)",
    "IP address is blocklisted",
    "IP address is locked",
    "IP allowlist (CIDR supported)",
    "IP blocklist (CIDR supported)",
    "Lock duration (minutes)",
    "Lock removed.",
    "Log retention (days)",
    "Login log",
    "Login Security",
    "Login successful",
    "Manual lock",
    "Manual lock added.",
    "Manually locked by an administrator",
    "Method",
    "Minutes (0 = permanent)",
    "Missing TOTP or recovery code",
    "Next",
    "No active locks.",
    "No configurable YOURLS users were found.",
    "No matching log entries.",
    "One entry per line",
    "One-time recovery codes (shown only now)",
    "Open the otpauth link in an authenticator",
    "Page %1$d of %2$d",
    "Permanent",
    "Previous",
    "Reason",
    "Recovery codes regenerated. All previous recovery codes are now invalid.",
    "Recovery codes remaining",
    "Reset",
    "Reset recovery codes",
    "Result",
    "Run retention cleanup now",
    "Save security settings",
    "Secret:",
    "Security settings saved.",
    "Settings were not saved. Invalid IP/CIDR entries: %s",
    "Source",
    "Submit the current six-digit code shown by the authenticator.",
    "Success",
    "Successful logs",
    "Successful only",
    "Target",
    "The code is invalid or the temporary secret expired. TOTP was not enabled.",
    "The lock does not exist or was already removed.",
    "Time (UTC)",
    "To date",
    "TOTP applies only to web username/password login; YOURLS API signature authentication is unchanged. Secrets are encrypted with a key derived from the site Cookie Key.",
    "TOTP code already used",
    "TOTP disabled for this user.",
    "TOTP enabled. Save the recovery codes below in a secure offline location now.",
    "TOTP is not enabled for any user.",
    "TOTP is not enabled for this user.",
    "TOTP two-factor authentication",
    "Trusted proxy IP/CIDR",
    "Type",
    "Unlock",
    "User",
    "User (exact)",
    "User allowlist",
    "User blocklist",
    "User is blocklisted",
    "User is locked",
    "Verify and enable",
    "Verify TOTP for %s",
    "Wonder Login Security",
    "X-Forwarded-For is read only when the direct source matches this list.",
]

LOCALE_META = {
    "en_US": ("English", "nplurals=2; plural=(n != 1);"),
    "zh_CN": ("简体中文", "nplurals=1; plural=0;"),
    "fr_FR": ("Français", "nplurals=2; plural=(n > 1);"),
    "ru_RU": ("Русский", "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);"),
    "ja": ("日本語", "nplurals=1; plural=0;"),
    "es_ES": ("Español", "nplurals=2; plural=(n != 1);"),
    "pt_BR": ("Português (Brasil)", "nplurals=2; plural=(n > 1);"),
}

# Translations are aligned with MESSAGES. English uses the msgid as msgstr.
TRANSLATIONS = {
    "zh_CN": [
        "%d 次登录失败",
        "已生成临时密钥。请在 10 分钟内验证；验证成功前 TOTP 保持关闭。",
        "操作",
        "添加锁定",
        "全部",
        "全部日志",
        "所有时间均以 UTC 记录。白名单仅绕过同类型的黑名单和锁定；TOTP 始终需要验证。",
        "验证码或恢复码（启用 TOTP 时必填）",
        "自动锁定与日志策略",
        "自动锁定 IP 地址",
        "自动锁定用户",
        "无法创建 TOTP 密钥。请确认用户存在，并且 PHP 支持 Sodium 或 OpenSSL。",
        "当前锁定",
        "当前 6 位验证码",
        "删除",
        "确定删除所选日志？此操作无法撤销。",
        "已删除 %d 条超过保留期的日志。",
        "已删除 %d 条登录日志。",
        "探测周期（分钟）",
        "关闭 TOTP",
        "确定为此用户关闭 TOTP？",
        "每个恢复码只能使用一次。请将它们保存到密码管理器或其他离线安全位置。",
        "启用时间（UTC）",
        "输入下方密钥，或在支持 otpauth 链接的设备上打开该链接。",
        "到期时间",
        "失败",
        "失败日志",
        "仅失败",
        "失败次数阈值",
        "筛选",
        "起始日期",
        "生成或更换 TOTP 密钥",
        "在认证器中选择手动输入密钥，并选择基于时间的类型。",
        "锁定目标无效。手动 IP 锁定仅接受一个地址。",
        "TOTP 或恢复码无效",
        "用户名或密码错误",
        "IP（精确）",
        "IP 地址位于黑名单",
        "IP 地址已锁定",
        "IP 白名单（支持 CIDR）",
        "IP 黑名单（支持 CIDR）",
        "锁定时间（分钟）",
        "锁定已解除。",
        "日志保留（天）",
        "登录日志",
        "登录安全",
        "登录成功",
        "手动锁定",
        "已添加手动锁定。",
        "由管理员手动锁定",
        "方式",
        "分钟（0 = 永久）",
        "缺少 TOTP 或恢复码",
        "下一页",
        "没有有效锁定。",
        "未发现可配置的 YOURLS 用户。",
        "没有符合条件的日志。",
        "每行一个值",
        "一次性恢复码（仅显示本次）",
        "在认证器中打开 otpauth 链接",
        "第 %1$d / %2$d 页",
        "永久",
        "上一页",
        "原因",
        "恢复码已重新生成，所有旧恢复码现已失效。",
        "剩余恢复码",
        "重置",
        "重置恢复码",
        "结果",
        "立即执行保留期清理",
        "保存安全设置",
        "密钥：",
        "安全设置已保存。",
        "设置未保存。以下 IP/CIDR 条目无效：%s",
        "来源",
        "提交认证器当前显示的 6 位验证码。",
        "成功",
        "成功日志",
        "仅成功",
        "目标",
        "验证码无效或临时密钥已过期，TOTP 尚未启用。",
        "锁定不存在或已解除。",
        "时间（UTC）",
        "结束日期",
        "TOTP 仅作用于网页用户名/密码登录；YOURLS API 签名认证不受影响。密钥使用站点 Cookie Key 派生的密钥加密保存。",
        "TOTP 验证码已被使用",
        "已为该用户关闭 TOTP。",
        "TOTP 已启用。请立即将下方恢复码保存到安全的离线位置。",
        "尚未为任何用户启用 TOTP。",
        "该用户未启用 TOTP。",
        "TOTP 双因素认证",
        "可信代理 IP/CIDR",
        "类型",
        "解除锁定",
        "用户",
        "用户（精确）",
        "用户白名单",
        "用户黑名单",
        "用户位于黑名单",
        "用户已锁定",
        "验证并启用",
        "为 %s 验证 TOTP",
        "Wonder 登录安全",
        "只有直连来源命中此列表时，才读取 X-Forwarded-For。",
    ],
    "fr_FR": [
        "%d tentatives de connexion échouées",
        "Un secret temporaire a été généré. Vérifiez-le dans les 10 minutes. TOTP reste désactivé jusqu’à la réussite de la vérification.",
        "Actions",
        "Ajouter un verrouillage",
        "Tous",
        "Tous les journaux",
        "Toutes les heures sont enregistrées en UTC. Une liste d’autorisation contourne uniquement les listes de blocage et les verrouillages du même type ; TOTP reste toujours requis.",
        "Code d’authentification ou de récupération (requis lorsque TOTP est activé)",
        "Politique de verrouillage automatique et de journalisation",
        "Verrouiller automatiquement les adresses IP",
        "Verrouiller automatiquement les utilisateurs",
        "Impossible de créer un secret TOTP. Vérifiez que l’utilisateur existe et que PHP prend en charge Sodium ou OpenSSL.",
        "Verrouillages actuels",
        "Code actuel à six chiffres",
        "Supprimer",
        "Supprimer les journaux sélectionnés ? Cette action est irréversible.",
        "%d entrées antérieures à la période de conservation ont été supprimées.",
        "%d entrées du journal de connexion ont été supprimées.",
        "Fenêtre de détection (minutes)",
        "Désactiver TOTP",
        "Désactiver TOTP pour cet utilisateur ?",
        "Chaque code de récupération ne peut être utilisé qu’une fois. Conservez-les dans un gestionnaire de mots de passe ou un autre emplacement hors ligne sécurisé.",
        "Activé le (UTC)",
        "Saisissez le secret ci-dessous ou ouvrez le lien sur un appareil compatible avec les liens otpauth.",
        "Expiration",
        "Échec",
        "Journaux d’échec",
        "Échecs uniquement",
        "Seuil de tentatives échouées",
        "Filtrer",
        "Date de début",
        "Générer ou remplacer le secret TOTP",
        "Dans votre application d’authentification, choisissez la saisie manuelle de la clé et sélectionnez le type basé sur le temps.",
        "Cible de verrouillage non valide. Un verrouillage IP manuel n’accepte qu’une seule adresse.",
        "Code TOTP ou de récupération non valide",
        "Nom d’utilisateur ou mot de passe non valide",
        "IP (exacte)",
        "L’adresse IP figure sur la liste de blocage",
        "L’adresse IP est verrouillée",
        "Liste d’autorisation IP (CIDR pris en charge)",
        "Liste de blocage IP (CIDR pris en charge)",
        "Durée du verrouillage (minutes)",
        "Verrouillage supprimé.",
        "Conservation des journaux (jours)",
        "Journal de connexion",
        "Sécurité de connexion",
        "Connexion réussie",
        "Verrouillage manuel",
        "Verrouillage manuel ajouté.",
        "Verrouillé manuellement par un administrateur",
        "Méthode",
        "Minutes (0 = permanent)",
        "Code TOTP ou de récupération manquant",
        "Suivant",
        "Aucun verrouillage actif.",
        "Aucun utilisateur YOURLS configurable n’a été trouvé.",
        "Aucune entrée de journal correspondante.",
        "Une entrée par ligne",
        "Codes de récupération à usage unique (affichés uniquement maintenant)",
        "Ouvrir le lien otpauth dans une application d’authentification",
        "Page %1$d sur %2$d",
        "Permanent",
        "Précédent",
        "Motif",
        "Les codes de récupération ont été régénérés. Tous les anciens codes sont désormais invalides.",
        "Codes de récupération restants",
        "Réinitialiser",
        "Réinitialiser les codes de récupération",
        "Résultat",
        "Exécuter maintenant le nettoyage selon la période de conservation",
        "Enregistrer les paramètres de sécurité",
        "Secret :",
        "Paramètres de sécurité enregistrés.",
        "Les paramètres n’ont pas été enregistrés. Entrées IP/CIDR non valides : %s",
        "Source",
        "Envoyez le code actuel à six chiffres affiché par l’application d’authentification.",
        "Réussite",
        "Journaux réussis",
        "Réussites uniquement",
        "Cible",
        "Le code est non valide ou le secret temporaire a expiré. TOTP n’a pas été activé.",
        "Le verrouillage n’existe pas ou a déjà été supprimé.",
        "Heure (UTC)",
        "Date de fin",
        "TOTP s’applique uniquement à la connexion Web par nom d’utilisateur et mot de passe ; l’authentification par signature de l’API YOURLS reste inchangée. Les secrets sont chiffrés avec une clé dérivée de la Cookie Key du site.",
        "Code TOTP déjà utilisé",
        "TOTP désactivé pour cet utilisateur.",
        "TOTP activé. Enregistrez immédiatement les codes de récupération ci-dessous dans un emplacement hors ligne sécurisé.",
        "TOTP n’est activé pour aucun utilisateur.",
        "TOTP n’est pas activé pour cet utilisateur.",
        "Authentification à deux facteurs TOTP",
        "IP/CIDR du proxy de confiance",
        "Type",
        "Déverrouiller",
        "Utilisateur",
        "Utilisateur (exact)",
        "Liste d’autorisation des utilisateurs",
        "Liste de blocage des utilisateurs",
        "L’utilisateur figure sur la liste de blocage",
        "L’utilisateur est verrouillé",
        "Vérifier et activer",
        "Vérifier TOTP pour %s",
        "Sécurité de connexion Wonder",
        "X-Forwarded-For est lu uniquement lorsque la source directe correspond à cette liste.",
    ],
    "ru_RU": [
        "%d неудачных попыток входа",
        "Создан временный секрет. Подтвердите его в течение 10 минут. TOTP останется отключённым до успешной проверки.",
        "Действия",
        "Добавить блокировку",
        "Все",
        "Все записи журнала",
        "Всё время фиксируется в UTC. Список разрешений обходит только списки блокировки и блокировки того же типа; проверка TOTP выполняется всегда.",
        "Код аутентификации или восстановления (обязателен, если включён TOTP)",
        "Политика автоматической блокировки и журналирования",
        "Автоматически блокировать IP-адреса",
        "Автоматически блокировать пользователей",
        "Не удалось создать секрет TOTP. Убедитесь, что пользователь существует и PHP поддерживает Sodium или OpenSSL.",
        "Текущие блокировки",
        "Текущий шестизначный код",
        "Удалить",
        "Удалить выбранные записи журнала? Это действие нельзя отменить.",
        "Удалено записей старше срока хранения: %d.",
        "Удалено записей журнала входа: %d.",
        "Окно обнаружения (минуты)",
        "Отключить TOTP",
        "Отключить TOTP для этого пользователя?",
        "Каждый код восстановления можно использовать только один раз. Храните их в менеджере паролей или другом безопасном автономном месте.",
        "Включено (UTC)",
        "Введите секрет ниже или откройте ссылку на устройстве, поддерживающем ссылки otpauth.",
        "Истекает",
        "Ошибка",
        "Журнал ошибок",
        "Только ошибки",
        "Порог неудачных попыток",
        "Фильтр",
        "Начальная дата",
        "Создать или заменить секрет TOTP",
        "В приложении-аутентификаторе выберите ручной ввод ключа и тип, основанный на времени.",
        "Недопустимая цель блокировки. Для ручной блокировки IP можно указать только один адрес.",
        "Недопустимый код TOTP или восстановления",
        "Неверное имя пользователя или пароль",
        "IP (точное совпадение)",
        "IP-адрес находится в списке блокировки",
        "IP-адрес заблокирован",
        "Список разрешённых IP (поддерживается CIDR)",
        "Список блокируемых IP (поддерживается CIDR)",
        "Длительность блокировки (минуты)",
        "Блокировка снята.",
        "Хранение журнала (дни)",
        "Журнал входа",
        "Безопасность входа",
        "Вход выполнен успешно",
        "Ручная блокировка",
        "Ручная блокировка добавлена.",
        "Заблокировано администратором вручную",
        "Метод",
        "Минуты (0 = бессрочно)",
        "Отсутствует код TOTP или восстановления",
        "Далее",
        "Нет активных блокировок.",
        "Настраиваемые пользователи YOURLS не найдены.",
        "Подходящие записи журнала не найдены.",
        "По одному значению в строке",
        "Одноразовые коды восстановления (показываются только сейчас)",
        "Открыть ссылку otpauth в приложении-аутентификаторе",
        "Страница %1$d из %2$d",
        "Бессрочно",
        "Назад",
        "Причина",
        "Коды восстановления созданы заново. Все предыдущие коды теперь недействительны.",
        "Оставшиеся коды восстановления",
        "Сбросить",
        "Сбросить коды восстановления",
        "Результат",
        "Запустить очистку по сроку хранения сейчас",
        "Сохранить настройки безопасности",
        "Секрет:",
        "Настройки безопасности сохранены.",
        "Настройки не сохранены. Недопустимые значения IP/CIDR: %s",
        "Источник",
        "Отправьте текущий шестизначный код из приложения-аутентификатора.",
        "Успешно",
        "Журнал успешных входов",
        "Только успешные",
        "Цель",
        "Код недействителен или срок действия временного секрета истёк. TOTP не был включён.",
        "Блокировка не существует или уже снята.",
        "Время (UTC)",
        "Конечная дата",
        "TOTP применяется только для входа через веб-интерфейс по имени пользователя и паролю; аутентификация по подписи API YOURLS не изменяется. Секреты шифруются ключом, производным от Cookie Key сайта.",
        "Код TOTP уже использован",
        "TOTP отключён для этого пользователя.",
        "TOTP включён. Немедленно сохраните приведённые ниже коды восстановления в безопасном автономном месте.",
        "TOTP не включён ни для одного пользователя.",
        "TOTP не включён для этого пользователя.",
        "Двухфакторная аутентификация TOTP",
        "IP/CIDR доверенного прокси",
        "Тип",
        "Разблокировать",
        "Пользователь",
        "Пользователь (точное совпадение)",
        "Список разрешённых пользователей",
        "Список блокируемых пользователей",
        "Пользователь находится в списке блокировки",
        "Пользователь заблокирован",
        "Проверить и включить",
        "Проверить TOTP для %s",
        "Безопасность входа Wonder",
        "X-Forwarded-For считывается, только если прямой источник соответствует этому списку.",
    ],
    "ja": [
        "%d 回のログイン失敗",
        "一時シークレットを生成しました。10 分以内に確認してください。確認に成功するまで TOTP は無効のままです。",
        "操作",
        "ロックを追加",
        "すべて",
        "すべてのログ",
        "時刻はすべて UTC で記録されます。許可リストは同じ種類のブロックリストとロックだけを回避し、TOTP は常に検証されます。",
        "認証コードまたはリカバリーコード（TOTP が有効な場合は必須）",
        "自動ロックとログポリシー",
        "IP アドレスを自動的にロック",
        "ユーザーを自動的にロック",
        "TOTP シークレットを作成できませんでした。ユーザーが存在し、PHP が Sodium または OpenSSL をサポートしていることを確認してください。",
        "現在のロック",
        "現在の 6 桁コード",
        "削除",
        "選択したログを削除しますか？この操作は元に戻せません。",
        "保存期間を過ぎたログを %d 件削除しました。",
        "ログインログを %d 件削除しました。",
        "検出期間（分）",
        "TOTP を無効化",
        "このユーザーの TOTP を無効にしますか？",
        "各リカバリーコードは 1 回だけ使用できます。パスワードマネージャーなど、安全なオフラインの場所に保存してください。",
        "有効化日時（UTC）",
        "以下のシークレットを入力するか、otpauth リンクをサポートする端末でリンクを開いてください。",
        "有効期限",
        "失敗",
        "失敗ログ",
        "失敗のみ",
        "失敗回数のしきい値",
        "絞り込み",
        "開始日",
        "TOTP シークレットを生成または置換",
        "認証アプリでキーの手動入力を選び、時間ベースの種類を選択してください。",
        "ロック対象が無効です。IP の手動ロックでは 1 つのアドレスだけを指定できます。",
        "TOTP またはリカバリーコードが無効です",
        "ユーザー名またはパスワードが無効です",
        "IP（完全一致）",
        "IP アドレスはブロックリストに登録されています",
        "IP アドレスはロックされています",
        "IP 許可リスト（CIDR 対応）",
        "IP ブロックリスト（CIDR 対応）",
        "ロック時間（分）",
        "ロックを解除しました。",
        "ログ保存期間（日）",
        "ログインログ",
        "ログインセキュリティ",
        "ログイン成功",
        "手動ロック",
        "手動ロックを追加しました。",
        "管理者による手動ロック",
        "方式",
        "分（0 = 無期限）",
        "TOTP またはリカバリーコードがありません",
        "次へ",
        "有効なロックはありません。",
        "設定可能な YOURLS ユーザーが見つかりませんでした。",
        "条件に一致するログはありません。",
        "1 行に 1 件",
        "ワンタイムリカバリーコード（今回のみ表示）",
        "認証アプリで otpauth リンクを開く",
        "%1$d / %2$d ページ",
        "無期限",
        "前へ",
        "理由",
        "リカバリーコードを再生成しました。以前のコードはすべて無効になりました。",
        "残りのリカバリーコード",
        "リセット",
        "リカバリーコードをリセット",
        "結果",
        "保存期間に基づくクリーンアップを今すぐ実行",
        "セキュリティ設定を保存",
        "シークレット:",
        "セキュリティ設定を保存しました。",
        "設定は保存されませんでした。無効な IP/CIDR エントリ: %s",
        "発生元",
        "認証アプリに表示されている現在の 6 桁コードを送信してください。",
        "成功",
        "成功ログ",
        "成功のみ",
        "対象",
        "コードが無効か、一時シークレットの有効期限が切れています。TOTP は有効化されませんでした。",
        "ロックが存在しないか、すでに解除されています。",
        "時刻（UTC）",
        "終了日",
        "TOTP は Web のユーザー名/パスワードによるログインだけに適用されます。YOURLS API の署名認証には影響しません。シークレットはサイトの Cookie Key から派生したキーで暗号化されます。",
        "TOTP コードはすでに使用されています",
        "このユーザーの TOTP を無効にしました。",
        "TOTP を有効にしました。以下のリカバリーコードを今すぐ安全なオフラインの場所に保存してください。",
        "TOTP が有効なユーザーはいません。",
        "このユーザーでは TOTP が有効になっていません。",
        "TOTP 2 要素認証",
        "信頼するプロキシの IP/CIDR",
        "種類",
        "ロック解除",
        "ユーザー",
        "ユーザー（完全一致）",
        "ユーザー許可リスト",
        "ユーザーブロックリスト",
        "ユーザーはブロックリストに登録されています",
        "ユーザーはロックされています",
        "確認して有効化",
        "%s の TOTP を確認",
        "Wonder ログインセキュリティ",
        "直接の接続元がこのリストに一致する場合にのみ X-Forwarded-For を読み取ります。",
    ],
    "es_ES": [
        "%d intentos de inicio de sesión fallidos",
        "Se ha generado un secreto temporal. Verifícalo en un plazo de 10 minutos. TOTP permanecerá desactivado hasta que la verificación sea correcta.",
        "Acciones",
        "Añadir bloqueo",
        "Todo",
        "Todos los registros",
        "Todas las horas se registran en UTC. Una lista de permitidos solo omite las listas de bloqueados y los bloqueos del mismo tipo; TOTP se exige siempre.",
        "Código de autenticación o recuperación (obligatorio cuando TOTP está activado)",
        "Política de bloqueo automático y registro",
        "Bloquear automáticamente direcciones IP",
        "Bloquear automáticamente usuarios",
        "No se pudo crear un secreto TOTP. Confirma que el usuario existe y que PHP admite Sodium u OpenSSL.",
        "Bloqueos actuales",
        "Código actual de seis dígitos",
        "Eliminar",
        "¿Eliminar los registros seleccionados? Esta acción no se puede deshacer.",
        "Se eliminaron %d entradas anteriores al periodo de conservación.",
        "Se eliminaron %d entradas del registro de acceso.",
        "Ventana de detección (minutos)",
        "Desactivar TOTP",
        "¿Desactivar TOTP para este usuario?",
        "Cada código de recuperación solo se puede usar una vez. Guárdalos en un gestor de contraseñas o en otra ubicación segura sin conexión.",
        "Activado el (UTC)",
        "Introduce el secreto de abajo o abre el enlace en un dispositivo compatible con enlaces otpauth.",
        "Caduca",
        "Fallido",
        "Registros fallidos",
        "Solo fallidos",
        "Umbral de intentos fallidos",
        "Filtrar",
        "Fecha inicial",
        "Generar o sustituir el secreto TOTP",
        "En la aplicación de autenticación, elige la entrada manual de clave y selecciona el tipo basado en tiempo.",
        "El objetivo del bloqueo no es válido. Los bloqueos manuales de IP solo aceptan una dirección.",
        "Código TOTP o de recuperación no válido",
        "Nombre de usuario o contraseña no válidos",
        "IP (exacta)",
        "La dirección IP está en la lista de bloqueados",
        "La dirección IP está bloqueada",
        "Lista de IP permitidas (admite CIDR)",
        "Lista de IP bloqueadas (admite CIDR)",
        "Duración del bloqueo (minutos)",
        "Bloqueo eliminado.",
        "Conservación del registro (días)",
        "Registro de acceso",
        "Seguridad de acceso",
        "Inicio de sesión correcto",
        "Bloqueo manual",
        "Bloqueo manual añadido.",
        "Bloqueado manualmente por un administrador",
        "Método",
        "Minutos (0 = permanente)",
        "Falta el código TOTP o de recuperación",
        "Siguiente",
        "No hay bloqueos activos.",
        "No se encontraron usuarios de YOURLS configurables.",
        "No hay entradas de registro coincidentes.",
        "Una entrada por línea",
        "Códigos de recuperación de un solo uso (solo se muestran ahora)",
        "Abrir el enlace otpauth en una aplicación de autenticación",
        "Página %1$d de %2$d",
        "Permanente",
        "Anterior",
        "Motivo",
        "Los códigos de recuperación se han regenerado. Todos los códigos anteriores ya no son válidos.",
        "Códigos de recuperación restantes",
        "Restablecer",
        "Restablecer códigos de recuperación",
        "Resultado",
        "Ejecutar ahora la limpieza por periodo de conservación",
        "Guardar la configuración de seguridad",
        "Secreto:",
        "Configuración de seguridad guardada.",
        "La configuración no se guardó. Entradas IP/CIDR no válidas: %s",
        "Origen",
        "Envía el código actual de seis dígitos que muestra la aplicación de autenticación.",
        "Correcto",
        "Registros correctos",
        "Solo correctos",
        "Objetivo",
        "El código no es válido o el secreto temporal ha caducado. TOTP no se ha activado.",
        "El bloqueo no existe o ya se ha eliminado.",
        "Hora (UTC)",
        "Fecha final",
        "TOTP solo se aplica al inicio de sesión web con usuario y contraseña; la autenticación por firma de la API de YOURLS no cambia. Los secretos se cifran con una clave derivada de la Cookie Key del sitio.",
        "El código TOTP ya se ha utilizado",
        "TOTP desactivado para este usuario.",
        "TOTP activado. Guarda ahora los códigos de recuperación siguientes en una ubicación segura sin conexión.",
        "TOTP no está activado para ningún usuario.",
        "TOTP no está activado para este usuario.",
        "Autenticación de dos factores TOTP",
        "IP/CIDR del proxy de confianza",
        "Tipo",
        "Desbloquear",
        "Usuario",
        "Usuario (exacto)",
        "Lista de usuarios permitidos",
        "Lista de usuarios bloqueados",
        "El usuario está en la lista de bloqueados",
        "El usuario está bloqueado",
        "Verificar y activar",
        "Verificar TOTP para %s",
        "Seguridad de acceso Wonder",
        "X-Forwarded-For solo se lee cuando el origen directo coincide con esta lista.",
    ],
    "pt_BR": [
        "%d tentativas de login com falha",
        "Um segredo temporário foi gerado. Verifique-o em até 10 minutos. O TOTP permanecerá desativado até que a verificação seja concluída.",
        "Ações",
        "Adicionar bloqueio",
        "Todos",
        "Todos os logs",
        "Todos os horários são registrados em UTC. Uma lista de permissões ignora apenas listas de bloqueio e bloqueios do mesmo tipo; o TOTP é sempre exigido.",
        "Código de autenticação ou recuperação (obrigatório quando o TOTP está ativado)",
        "Política de bloqueio automático e registro",
        "Bloquear endereços IP automaticamente",
        "Bloquear usuários automaticamente",
        "Não foi possível criar um segredo TOTP. Confirme se o usuário existe e se o PHP oferece suporte a Sodium ou OpenSSL.",
        "Bloqueios atuais",
        "Código atual de seis dígitos",
        "Excluir",
        "Excluir os logs selecionados? Esta ação não pode ser desfeita.",
        "%d entradas anteriores ao período de retenção foram excluídas.",
        "%d entradas do log de login foram excluídas.",
        "Janela de detecção (minutos)",
        "Desativar TOTP",
        "Desativar o TOTP para este usuário?",
        "Cada código de recuperação pode ser usado apenas uma vez. Armazene-os em um gerenciador de senhas ou em outro local seguro e offline.",
        "Ativado em (UTC)",
        "Insira o segredo abaixo ou abra o link em um dispositivo compatível com links otpauth.",
        "Expira",
        "Falha",
        "Logs com falha",
        "Somente falhas",
        "Limite de tentativas com falha",
        "Filtrar",
        "Data inicial",
        "Gerar ou substituir o segredo TOTP",
        "No aplicativo autenticador, escolha a entrada manual da chave e selecione o tipo baseado em tempo.",
        "Destino de bloqueio inválido. Bloqueios manuais de IP aceitam apenas um endereço.",
        "Código TOTP ou de recuperação inválido",
        "Nome de usuário ou senha inválidos",
        "IP (exato)",
        "O endereço IP está na lista de bloqueio",
        "O endereço IP está bloqueado",
        "Lista de IPs permitidos (compatível com CIDR)",
        "Lista de IPs bloqueados (compatível com CIDR)",
        "Duração do bloqueio (minutos)",
        "Bloqueio removido.",
        "Retenção do log (dias)",
        "Log de login",
        "Segurança de login",
        "Login bem-sucedido",
        "Bloqueio manual",
        "Bloqueio manual adicionado.",
        "Bloqueado manualmente por um administrador",
        "Método",
        "Minutos (0 = permanente)",
        "Código TOTP ou de recuperação ausente",
        "Próxima",
        "Nenhum bloqueio ativo.",
        "Nenhum usuário configurável do YOURLS foi encontrado.",
        "Nenhuma entrada de log correspondente.",
        "Uma entrada por linha",
        "Códigos de recuperação de uso único (exibidos somente agora)",
        "Abrir o link otpauth em um aplicativo autenticador",
        "Página %1$d de %2$d",
        "Permanente",
        "Anterior",
        "Motivo",
        "Os códigos de recuperação foram gerados novamente. Todos os códigos anteriores agora são inválidos.",
        "Códigos de recuperação restantes",
        "Redefinir",
        "Redefinir códigos de recuperação",
        "Resultado",
        "Executar agora a limpeza pelo período de retenção",
        "Salvar configurações de segurança",
        "Segredo:",
        "Configurações de segurança salvas.",
        "As configurações não foram salvas. Entradas IP/CIDR inválidas: %s",
        "Origem",
        "Envie o código atual de seis dígitos exibido pelo aplicativo autenticador.",
        "Sucesso",
        "Logs bem-sucedidos",
        "Somente bem-sucedidos",
        "Destino",
        "O código é inválido ou o segredo temporário expirou. O TOTP não foi ativado.",
        "O bloqueio não existe ou já foi removido.",
        "Horário (UTC)",
        "Data final",
        "O TOTP se aplica apenas ao login pela web com nome de usuário e senha; a autenticação por assinatura da API do YOURLS não é alterada. Os segredos são criptografados com uma chave derivada da Cookie Key do site.",
        "O código TOTP já foi usado",
        "TOTP desativado para este usuário.",
        "TOTP ativado. Salve agora os códigos de recuperação abaixo em um local seguro e offline.",
        "O TOTP não está ativado para nenhum usuário.",
        "O TOTP não está ativado para este usuário.",
        "Autenticação de dois fatores TOTP",
        "IP/CIDR do proxy confiável",
        "Tipo",
        "Desbloquear",
        "Usuário",
        "Usuário (exato)",
        "Lista de usuários permitidos",
        "Lista de usuários bloqueados",
        "O usuário está na lista de bloqueio",
        "O usuário está bloqueado",
        "Verificar e ativar",
        "Verificar TOTP para %s",
        "Segurança de Login Wonder",
        "O X-Forwarded-For é lido apenas quando a origem direta corresponde a esta lista.",
    ],
}


PHP_PATTERN = re.compile(
    r"yourls_(?:_|e)\(\s*'((?:\\.|[^'])*)'\s*,\s*WL4Y_TEXTDOMAIN"
)
PLACEHOLDER_PATTERN = re.compile(r"%(?:\d+\$)?[ds]")


def php_unescape(value: str) -> str:
    """Decode the limited escapes used by the plugin's single-quoted PHP strings."""
    return value.replace("\\'", "'").replace("\\\\", "\\")


def extract_messages() -> tuple[list[str], dict[str, list[str]]]:
    """Extract translatable strings and source references from PHP files."""
    references: dict[str, list[str]] = {}
    for path in sorted(ROOT.rglob("*.php")):
        relative = path.relative_to(ROOT).as_posix()
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in PHP_PATTERN.finditer(line):
                message = php_unescape(match.group(1))
                references.setdefault(message, []).append(f"{relative}:{line_number}")
    return sorted(references), references


def po_quote(value: str) -> str:
    """Quote a single-line gettext string."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t").replace("\n", "\\n")
    return f'"{escaped}"'


def catalog_header(locale: str, plural_forms: str) -> str:
    """Return the metadata header stored in PO and MO catalogs."""
    return (
        "Project-Id-Version: Wonder Login for YOURLS 1.0\n"
        "Report-Msgid-Bugs-To: https://github.com/WonderSpaceTech/Wonder-Login-for-YOURLS/issues\n"
        "POT-Creation-Date: 2026-08-26 00:00+0000\n"
        "PO-Revision-Date: 2026-08-26 00:00+0000\n"
        "Last-Translator: Wonder\n"
        "Language-Team: WonderSpaceTech\n"
        f"Language: {locale}\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/plain; charset=UTF-8\n"
        "Content-Transfer-Encoding: 8bit\n"
        f"Plural-Forms: {plural_forms}\n"
        f"X-Domain: {DOMAIN}\n"
    )


def write_po(path: Path, locale: str, translations: list[str], references: dict[str, list[str]]) -> None:
    """Write a deterministic PO catalog."""
    _, plural_forms = LOCALE_META[locale]
    lines = [
        f"# {LOCALE_META[locale][0]} translations for Wonder Login for YOURLS.",
        "# Copyright (C) 2026 Wonder",
        "# This file is distributed under the MIT license.",
        "#",
        'msgid ""',
        'msgstr ""',
    ]
    for header_line in catalog_header(locale, plural_forms).splitlines(keepends=True):
        lines.append(po_quote(header_line))

    for message, translation in zip(MESSAGES, translations, strict=True):
        lines.append("")
        if message in references:
            lines.append("#: " + " ".join(references[message]))
        if "%" in message:
            lines.append("#, php-format")
        lines.append("msgid " + po_quote(message))
        lines.append("msgstr " + po_quote(translation))

    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_pot(path: Path, references: dict[str, list[str]]) -> None:
    """Write the translation template."""
    lines = [
        "# Translation template for Wonder Login for YOURLS.",
        "# Copyright (C) 2026 Wonder",
        "# This file is distributed under the MIT license.",
        "#",
        'msgid ""',
        'msgstr ""',
    ]
    for header_line in catalog_header("", "nplurals=2; plural=(n != 1);").splitlines(keepends=True):
        lines.append(po_quote(header_line))

    for message in MESSAGES:
        lines.append("")
        lines.append("#: " + " ".join(references[message]))
        if "%" in message:
            lines.append("#, php-format")
        lines.append("msgid " + po_quote(message))
        lines.append('msgstr ""')

    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_mo(path: Path, locale: str, translations: list[str]) -> None:
    """Compile an MO file using the GNU gettext little-endian layout."""
    _, plural_forms = LOCALE_META[locale]
    catalog = {"": catalog_header(locale, plural_forms)}
    catalog.update(dict(zip(MESSAGES, translations, strict=True)))

    keys = sorted(catalog)
    original_blob = b""
    translated_blob = b""
    original_table: list[tuple[int, int]] = []
    translated_table: list[tuple[int, int]] = []

    count = len(keys)
    original_table_offset = 7 * 4
    translated_table_offset = original_table_offset + count * 8
    original_data_offset = translated_table_offset + count * 8

    for key in keys:
        encoded = key.encode("utf-8")
        original_table.append((len(encoded), original_data_offset + len(original_blob)))
        original_blob += encoded + b"\0"

    translated_data_offset = original_data_offset + len(original_blob)
    for key in keys:
        encoded = catalog[key].encode("utf-8")
        translated_table.append((len(encoded), translated_data_offset + len(translated_blob)))
        translated_blob += encoded + b"\0"

    output = [
        struct.pack(
            "<7I",
            0x950412DE,
            0,
            count,
            original_table_offset,
            translated_table_offset,
            0,
            original_data_offset,
        )
    ]
    output.extend(struct.pack("<2I", length, offset) for length, offset in original_table)
    output.extend(struct.pack("<2I", length, offset) for length, offset in translated_table)
    output.extend((original_blob, translated_blob))
    path.write_bytes(b"".join(output))


def main() -> None:
    """Validate source coverage, then build every catalog."""
    extracted, references = extract_messages()
    if set(extracted) != set(MESSAGES) or len(extracted) != len(MESSAGES):
        missing = sorted(set(extracted) - set(MESSAGES))
        stale = sorted(set(MESSAGES) - set(extracted))
        raise SystemExit(f"Translation source mismatch. Missing={missing!r}; stale={stale!r}")

    required_translations = set(LOCALE_META) - {"en_US"}
    if set(TRANSLATIONS) != required_translations:
        raise SystemExit(
            f"Locale mismatch. Required={sorted(required_translations)!r}; "
            f"found={sorted(TRANSLATIONS)!r}"
        )

    TRANSLATIONS_DIR.mkdir(parents=True, exist_ok=True)
    write_pot(TRANSLATIONS_DIR / f"{DOMAIN}.pot", references)

    for locale in LOCALE_META:
        translations = MESSAGES if locale == "en_US" else TRANSLATIONS[locale]
        if len(translations) != len(MESSAGES) or any(not item for item in translations):
            raise SystemExit(f"Incomplete translations for {locale}")
        for message, translation in zip(MESSAGES, translations, strict=True):
            if Counter(PLACEHOLDER_PATTERN.findall(message)) != Counter(
                PLACEHOLDER_PATTERN.findall(translation)
            ):
                raise SystemExit(
                    f"Placeholder mismatch for {locale}: {message!r} -> {translation!r}"
                )
        write_po(TRANSLATIONS_DIR / f"{DOMAIN}-{locale}.po", locale, translations, references)
        write_mo(TRANSLATIONS_DIR / f"{DOMAIN}-{locale}.mo", locale, translations)
        print(f"built {locale}: {len(translations)} messages")


if __name__ == "__main__":
    main()

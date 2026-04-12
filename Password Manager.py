import json
import os
import getpass
import base64
import hashlib
from cryptography.fernet import Fernet

DB_FILE = "passwords.json"

def derive_key(master_password: str) -> bytes:
    """PBKDF2: мастер-пароль → криптографический ключ"""
    salt = b"pysec-demo-static-salt"
    key = hashlib.pbkdf2_hmac(
        "sha256",
        master_password.encode("utf-8"),
        salt,
        200_000,  # 200k итераций = медленнее для перебора
        dklen=32,
    )
    return base64.urlsafe_b64encode(key)

def load_db() -> dict:
    """Загружаем хранилище (если оно существует)"""
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_db(db: dict) -> None:
    """Сохраняем хранилище с правильными правами доступа"""
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
    # На Unix: chmod 600 passwords.json (только владелец может читать)
    os.chmod(DB_FILE, 0o600)

def add_password(fernet: Fernet, db: dict) -> None:
    """Добавляем новый пароль"""
    service = input("Сервис (gmail, github, bank): ").strip()
    if service in db:
        if input("Сервис уже существует. Перезаписать? (y/n): ") != "y":
            return
    
    login = input("Логин / email: ").strip()
    password = getpass.getpass("Пароль (скрыт): ")

    # Шифруем как JSON
    data = json.dumps({"login": login, "password": password}).encode("utf-8")
    token = fernet.encrypt(data).decode("utf-8")

    db[service] = token
    save_db(db)
    print(f"[+] {service}: сохранено")

def list_services(db: dict) -> None:
    """Список всех сервисов"""
    if not db:
        print("[!] Хранилище пусто")
        return
    print("\n=== Ваши сервисы ===")
    for idx, name in enumerate(db.keys(), 1):
        print(f" {idx}. {name}")
    print()

def get_password(fernet: Fernet, db: dict) -> None:
    """Расшифровываем и показываем пароль"""
    service = input("Какой сервис? ").strip()
    token = db.get(service)
    
    if not token:
        print("[!] Такой записи нет")
        return
    
    try:
        data = fernet.decrypt(token.encode("utf-8"))
        record = json.loads(data.decode("utf-8"))
        print(f"\n📌 {service}")
        print(f"  Логин : {record['login']}")
        print(f"  Пароль: {record['password']}\n")
    except Exception as e:
        print("[!] Ошибка расшифровки (неверный мастер-пароль)")

def delete_password(db: dict) -> None:
    """Удаляем запись"""
    service = input("Какой сервис удалить? ").strip()
    if service in db:
        del db[service]
        save_db(db)
        print(f"[+] {service}: удалено")
    else:
        print("[!] Такой записи нет")

def main():
    print("╔════════════════════════════════════════╗")
    print("║  PySec Password Manager v0.1           ║")
    print("║  Зашифрованное хранилище паролей      ║")
    print("╚════════════════════════════════════════╝\n")
    
    master_password = getpass.getpass("🔑 Мастер-пароль: ")
    
    if not master_password:
        print("[!] Пароль не может быть пустым")
        return

    key = derive_key(master_password)
    fernet = Fernet(key)
    db = load_db()

    while True:
        print("\n[1] ➕ Добавить пароль")
        print("[2] 📋 Список сервисов")
        print("[3] 🔍 Получить пароль")
        print("[4] ❌ Удалить запись")
        print("[0] 🚪 Выход")

        choice = input("\n> ").strip()
        
        if choice == "1":
            add_password(fernet, db)
        elif choice == "2":
            list_services(db)
        elif choice == "3":
            get_password(fernet, db)
        elif choice == "4":
            delete_password(db)
        elif choice == "0":
            print("\n👋 До свидания!\n")
            break
        else:
            print("[!] Неизвестная команда")

if __name__ == "__main__":
    main()

# Документация API CryptoCore

Версия библиотеки — 0.1.0.

CryptoCore — учебная криптографическая библиотека на Python,
предоставляющая функции шифрования, хеширования,
аутентификации и получения ключей.

## Совместимость

- Python 3.10 или новее.
- PyCryptodome 3.23.0.
- Тестирование выполнено на Windows с Python 3.12.0.

Бинарные данные передаются в виде bytes.
Длины ключей и блоков указываются в байтах,
если явно не указано другое.

## Структура библиотеки

| Модуль | Назначение |
|--------|------------|
| cryptocore.csprng | Генерация случайных байтов |
| cryptocore.file_io | Бинарный файловый ввод-вывод |
| cryptocore.modes.ecb | Режим ECB и дополнение PKCS#7 |
| cryptocore.modes.cbc | Режим CBC |
| cryptocore.modes.cfb | Режим CFB-128 |
| cryptocore.modes.ofb | Режим OFB |
| cryptocore.modes.ctr | Режим CTR |
| cryptocore.modes.gcm | Аутентифицированное шифрование GCM |
| cryptocore.hash.sha256 | SHA-256 |
| cryptocore.hash.sha3_256 | SHA3-256 |
| cryptocore.mac.hmac | HMAC-SHA256 |
| cryptocore.aead.etm | Encrypt-then-MAC |
| cryptocore.kdf.pbkdf2 | Получение ключей из паролей |
| cryptocore.kdf.hkdf | Иерархия ключей |
| cryptocore.cli_parser | Интерфейс командной строки |

## Блочный шифр AES

CryptoCore использует примитив AES из Crypto.Cipher.AES
библиотеки PyCryptodome.

Размер блока составляет 16 байт.
Поддерживаемая длина ключа — 16 байт (AES-128).

Логика режимов шифрования реализована в модулях
пакета cryptocore.modes.

Отдельный публичный модуль cryptocore.aes отсутствует.
Для шифрования используются функции соответствующих режимов.

## Модуль cryptocore.csprng

Модуль обеспечивает получение криптографически стойких
случайных байтов средствами операционной системы.

### generate_random_bytes

```text
generate_random_bytes(num_bytes: int) -> bytes
```

**Назначение**

Генерирует случайную последовательность заданной длины
с помощью os.urandom.

**Параметры**

- num_bytes (int) — количество байтов, неотрицательное число.

**Возвращаемое значение**

- bytes — случайная последовательность заданной длины.

**Исключения**

- ValueError — отрицательное количество байтов.
- OSError — ошибка источника случайности операционной системы.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
nonce = generate_random_bytes(12)
```

**Безопасность**

Функция применяется для генерации ключей, IV, nonce и salt.
Секретные ключи необходимо защищать от постороннего доступа.

## Модуль cryptocore.file_io

Модуль предоставляет функции чтения и записи бинарных файлов.

### read_binary

```text
read_binary(path: str | Path) -> bytes
```

**Назначение**

Читает содержимое файла в бинарном режиме.

**Параметры**

- path (str или pathlib.Path) — путь к существующему файлу.

**Возвращаемое значение**

- bytes — содержимое файла.

**Исключения**

- FileNotFoundError — файл не найден.
- PermissionError — отсутствуют права на чтение.
- OSError — другие ошибки файловой системы.

**Пример**

```python
from cryptocore.file_io import read_binary

data = read_binary("input.bin")
```

**Ограничения**

Файл целиком загружается в оперативную память.

### write_binary

```text
write_binary(path: str | Path, data: bytes) -> None
```

**Назначение**

Записывает бинарные данные в файл.

**Параметры**

- path (str или pathlib.Path) — путь к выходному файлу.
- data (bytes) — записываемые данные.

**Возвращаемое значение**

- None.

**Исключения**

- FileNotFoundError — родительский каталог отсутствует.
- PermissionError — отсутствуют права на запись.
- OSError — другие ошибки файловой системы.

**Пример**

```python
from cryptocore.file_io import write_binary

write_binary("output.bin", b"Hello, CryptoCore!")
```

**Безопасность**

При записи существующее содержимое файла заменяется.
Для хранения ключей необходимо ограничивать доступ к файлу.

## Модули режимов шифрования AES

Все режимы используют AES-128 с размером блока 16 байт.

Общие параметры функций шифрования и расшифрования:

- data (bytes) — открытый текст или шифротекст.
- key (bytes) — секретный ключ длиной 16 байт.
- iv (bytes) — вектор инициализации длиной 16 байт,
  используется во всех перечисленных ниже режимах, кроме ECB.

Функции шифрования возвращают шифротекст в формате bytes.
Функции расшифрования возвращают исходные данные в формате bytes.

IV передаётся отдельно и автоматически к результату
функций этих модулей не добавляется.

### Модуль cryptocore.modes.ecb

Режим ECB шифрует каждый блок данных независимо.
Для дополнения данных используется схема PKCS#7.

#### add_padding и remove_padding

```text
add_padding(data: bytes) -> bytes
remove_padding(data: bytes) -> bytes
```

**Назначение**

- add_padding — добавляет от 1 до 16 байт дополнения PKCS#7.
- remove_padding — проверяет и удаляет дополнение PKCS#7.

**Параметры**

- data (bytes) — исходные данные или данные с дополнением.

**Возвращаемое значение**

- bytes — данные с добавленным или удалённым дополнением.

**Исключения**

- ValueError — некорректная длина данных или неверное
  дополнение при вызове remove_padding.

**Пример**

```python
from cryptocore.modes.ecb import add_padding, remove_padding

data = b"Hello"
padded = add_padding(data)
original = remove_padding(padded)

assert original == data
```

#### ecb_encrypt и ecb_decrypt

```text
ecb_encrypt(data: bytes, key: bytes) -> bytes
ecb_decrypt(data: bytes, key: bytes) -> bytes
```

**Назначение**

Шифрование и расшифрование данных в режиме ECB.
Дополнение добавляется и удаляется автоматически.

**Исключения**

- ValueError — неправильная длина ключа.
- ValueError — пустой шифротекст или его длина не кратна 16 байтам.
- ValueError — некорректное дополнение PKCS#7.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ecb import ecb_encrypt, ecb_decrypt

key = generate_random_bytes(16)
data = b"Hello"

encrypted = ecb_encrypt(data, key)
decrypted = ecb_decrypt(encrypted, key)

assert decrypted == data
```

**Безопасность**

Одинаковые блоки открытого текста при одном ключе
дают одинаковые блоки шифротекста.
Режим предназначен для учебных целей и тестирования.

### Модуль cryptocore.modes.cbc

```text
cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

**Назначение**

Шифрование и расшифрование в режиме CBC.
Каждый блок перед шифрованием объединяется операцией XOR
с предыдущим блоком шифротекста.
Для первого блока используется IV.

Дополнение PKCS#7 добавляется и удаляется автоматически.

**Исключения**

- ValueError — неправильная длина ключа или IV.
- ValueError — пустой шифротекст или его длина не кратна 16 байтам.
- ValueError — некорректное дополнение PKCS#7.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.cbc import cbc_encrypt, cbc_decrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
data = b"Hello"

encrypted = cbc_encrypt(data, key, iv)
decrypted = cbc_decrypt(encrypted, key, iv)

assert decrypted == data
```

**Безопасность**

Для каждого шифрования необходимо генерировать
новый непредсказуемый IV.
Проверка дополнения не обеспечивает проверку целостности.

### Модуль cryptocore.modes.cfb

```text
cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

**Назначение**

Шифрование и расшифрование в режиме CFB-128
с обратной связью по шифротексту.

Поддерживаются данные произвольной длины.
Дополнение не используется.
Длина результата равна длине входных данных.

**Исключения**

- ValueError — неправильная длина ключа или IV.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.cfb import cfb_encrypt, cfb_decrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
data = b"Hello"

encrypted = cfb_encrypt(data, key, iv)
decrypted = cfb_decrypt(encrypted, key, iv)

assert decrypted == data
```

**Безопасность**

Для каждого шифрования необходимо использовать
новый непредсказуемый IV.

### Модуль cryptocore.modes.ofb

```text
ofb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
ofb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

**Назначение**

Шифрование и расшифрование в режиме OFB.
Для обработки данных формируется последовательность байтов
гаммы, которая объединяется с данными операцией XOR.

Поддерживаются данные произвольной длины.
Дополнение не используется.
Длина результата равна длине входных данных.

**Исключения**

- ValueError — неправильная длина ключа или IV.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ofb import ofb_encrypt, ofb_decrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
data = b"Hello"

encrypted = ofb_encrypt(data, key, iv)
decrypted = ofb_decrypt(encrypted, key, iv)

assert decrypted == data
```

**Безопасность**

Запрещается повторно использовать одну и ту же пару
ключа и IV для шифрования разных сообщений.

### Модуль cryptocore.modes.ctr

```text
ctr_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
ctr_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

**Назначение**

Шифрование и расшифрование в режиме CTR.
IV используется как начальное значение 128-битного счётчика.
Счётчик представлен в порядке байтов big-endian
и увеличивается на единицу после каждого блока.

Поддерживаются данные произвольной длины.
Дополнение не используется.
Длина результата равна длине входных данных.

**Исключения**

- ValueError — неправильная длина ключа или IV.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ctr import ctr_encrypt, ctr_decrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)
data = b"Hello"

encrypted = ctr_encrypt(data, key, iv)
decrypted = ctr_decrypt(encrypted, key, iv)

assert decrypted == data
```

**Безопасность**

При использовании одного ключа значения счётчика
не должны повторяться, в том числе между сообщениями.

### Общие ограничения безопасности

Режимы ECB, CBC, CFB, OFB и CTR самостоятельно
не обеспечивают аутентификацию и контроль целостности данных.

Для одновременного обеспечения конфиденциальности
и целостности следует использовать GCM
или схему Encrypt-then-MAC.

## Модуль cryptocore.modes.gcm

Модуль реализует аутентифицированное шифрование AES-128-GCM
в соответствии с NIST SP 800-38D.

Поддерживает дополнительные аутентифицируемые данные (AAD),
которые участвуют в проверке подлинности и остаются открытыми.

### multiply_gf

```text
multiply_gf(x: int, y: int) -> int
```

**Назначение**

Выполняет умножение двух элементов поля GF(2^128).
Используется при вычислении GHASH.

**Параметры**

- x (int) — первый 128-битный элемент поля.
- y (int) — второй 128-битный элемент поля.

**Возвращаемое значение**

- int — результат умножения в поле GF(2^128).

**Ограничения**

Допустимый диапазон входных значений от 0 до 2^128 - 1.
Функция самостоятельно не проверяет этот диапазон.

**Пример**

```python
from cryptocore.modes.gcm import multiply_gf

x = int("0388dace60b6a392f328c2b971b2fe78", 16)
y = int("66e94bd4ef8a2c3b884cfa59ca342b2e", 16)

result = multiply_gf(x, y)

assert result == int("5e2ec746917062882c85b0685353deb7", 16)
```

### Класс GHASH

```text
GHASH(h: bytes)
```

**Назначение**

Вычисляет значение GHASH с последовательной обработкой
данных блоками по 16 байт.

**Параметры конструктора**

- h (bytes) — ключ хеширования длиной 16 байт.

**Методы**

```text
update(data: bytes) -> None
pad() -> None
digest() -> bytes
```

- update — принимает очередную часть данных и сохраняет
  остаток неполного блока.
- pad — дополняет неполный блок нулями и обрабатывает его.
- digest — возвращает 16-байтный результат,
  сохраняя текущее состояние объекта.

**Исключения**

- ValueError — длина ключа хеширования отличается от 16 байт.

**Пример**

```python
from cryptocore.modes.gcm import GHASH

h = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")

hasher = GHASH(h)
hasher.update(b"Hello")
hasher.update(b" World")
hasher.pad()

result = hasher.digest()

assert len(result) == 16
```

**Безопасность**

GHASH является компонентом GCM.
Использовать GHASH самостоятельно для аутентификации
сообщений нельзя.

### increment_counter

```text
increment_counter(counter: bytes) -> bytes
```

**Назначение**

Увеличивает младшие 32 бита счётчика на единицу
по модулю 2^32.

**Параметры**

- counter (bytes) — счётчик длиной 16 байт.

**Возвращаемое значение**

- bytes — обновлённый счётчик длиной 16 байт.

**Ограничения**

Функция предполагает, что передан корректный
16-байтный счётчик.

**Пример**

```python
from cryptocore.modes.gcm import increment_counter

counter = bytes(16)
result = increment_counter(counter)

assert result == bytes(15) + b"\x01"
```

### gctr

```text
gctr(key: bytes, counter: bytes, data: bytes) -> bytes
```

**Назначение**

Выполняет шифрование или расшифрование данных
с использованием счётчика GCM.

**Параметры**

- key (bytes) — ключ AES-128 длиной 16 байт.
- counter (bytes) — начальный счётчик длиной 16 байт.
- data (bytes) — входные данные.

**Возвращаемое значение**

- bytes — результат обработки той же длины,
  что и входные данные.

**Исключения**

- ValueError — неправильная длина ключа или счётчика.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import gctr

key = generate_random_bytes(16)
counter = generate_random_bytes(16)

encrypted = gctr(key, counter, b"Hello")
decrypted = gctr(key, counter, encrypted)

assert decrypted == b"Hello"
```

**Безопасность**

Функция gctr самостоятельно не проверяет подлинность данных.
Для аутентифицированного шифрования используется класс GCM.

### Исключение AuthenticationError

```text
class AuthenticationError(ValueError)
```

Возникает при неудачной проверке подлинности данных.

Используется в реализациях GCM и Encrypt-then-MAC.
При возникновении исключения открытый текст не возвращается.

### Класс GCM

```text
GCM(key: bytes, nonce: bytes | None = None)
```

**Назначение**

Обеспечивает шифрование и расшифрование данных
с проверкой подлинности в режиме AES-128-GCM.

**Параметры конструктора**

- key (bytes) — ключ AES-128 длиной 16 байт.
- nonce (bytes или None) — необязательное непустое значение.
  По умолчанию при каждом шифровании генерируется
  случайный nonce длиной 12 байт.

Nonce другой длины обрабатывается через GHASH.

**Методы**

```text
encrypt(plaintext: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes
decrypt(data: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes
```

**Параметры методов**

- plaintext (bytes) — открытый текст.
- data (bytes) — данные, содержащие nonce, шифротекст и тег.
- aad — дополнительные аутентифицируемые данные в виде bytes
  или последовательности частей bytes.
  По умолчанию используются пустые данные.

**Возвращаемое значение**

Метод encrypt возвращает последовательность байтов
в следующем формате.

```text
Nonce || Ciphertext || Tag
```

- Nonce — по умолчанию 12 байт.
- Ciphertext — шифротекст.
- Tag — тег аутентификации длиной 16 байт.

Метод decrypt возвращает открытый текст после успешной
проверки тега.

**Ограничения**

Максимальная длина сообщения составляет 2^36 - 32 байта.

Большие AAD можно передавать по частям.
Открытый текст и шифротекст обрабатываются в памяти целиком.

**Исключения**

- ValueError — неправильная длина ключа.
- ValueError — передан пустой nonce.
- ValueError — недостаточная длина входных данных.
- ValueError — превышена допустимая длина сообщения.
- AuthenticationError — неверный тег, AAD или несовпадение
  с явно заданным nonce.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.gcm import GCM, AuthenticationError

key = generate_random_bytes(16)
data = b"Secret message"
aad = b"Header"

gcm = GCM(key)
encrypted = gcm.encrypt(data, aad)

try:
    decrypted = gcm.decrypt(encrypted, aad)
    assert decrypted == data
except AuthenticationError:
    print("Authentication failed")
```

**Безопасность**

- Запрещается повторное использование nonce с одним ключом.
- Явно заданный nonce сохраняется в объекте GCM,
  поэтому повторное шифрование таким объектом опасно.
- Для обычного использования рекомендуется автоматическая
  генерация nonce.
- При расшифровании необходимо передать исходный AAD.
- Тег проверяется до расшифрования данных.
- Для сравнения тегов используется secrets.compare_digest.

## Модуль cryptocore.aead.etm

Модуль реализует схему Encrypt-then-MAC,
объединяющую AES-CTR и HMAC-SHA256.

### Класс EncryptThenMAC

```text
EncryptThenMAC(key: bytes)
```

**Назначение**

Обеспечивает конфиденциальность и проверку подлинности данных
с использованием отдельных ключей шифрования и аутентификации.

**Параметры конструктора**

- key (bytes) — ключевой материал длиной 48 байт.

Ключевой материал разделяется на две части.

- Первые 16 байт — ключ AES-128.
- Следующие 32 байта — ключ HMAC-SHA256.

**Методы**

```text
encrypt(plaintext: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes
decrypt(data: bytes, aad: bytes | Iterable[bytes] = b"") -> bytes
```

**Параметры методов**

- plaintext (bytes) — открытый текст.
- data (bytes) — результат метода encrypt.
- aad — дополнительные аутентифицируемые данные в виде bytes
  или последовательности частей bytes.

**Возвращаемое значение**

Метод encrypt возвращает данные в следующем формате.

```text
IV || Length || Ciphertext || HMAC
```

- IV — случайный вектор инициализации длиной 16 байт.
- Length — длина шифротекста в байтах, записанная
  в 8 байтах в порядке big-endian.
- Ciphertext — шифротекст AES-CTR.
- HMAC — тег аутентификации длиной 32 байта.

HMAC вычисляется для IV, поля длины, шифротекста и AAD.

Метод decrypt возвращает открытый текст после успешной
проверки HMAC и длины шифротекста.

**Исключения**

- ValueError — длина ключевого материала отличается от 48 байт.
- ValueError — входные данные короче 56 байт.
- ValueError — указанная длина шифротекста не совпадает
  с фактической.
- AuthenticationError — проверка HMAC завершилась неудачно.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.aead.etm import EncryptThenMAC
from cryptocore.modes.gcm import AuthenticationError

key = generate_random_bytes(48)
data = b"Secret message"
aad = b"Header"

etm = EncryptThenMAC(key)
encrypted = etm.encrypt(data, aad)

try:
    decrypted = etm.decrypt(encrypted, aad)
    assert decrypted == data
except AuthenticationError:
    print("Authentication failed")
```

**Безопасность**

- Для шифрования и аутентификации используются разные ключи.
- Для каждого шифрования генерируется новый случайный IV.
- HMAC проверяется до расшифрования.
- При ошибке аутентификации открытый текст не возвращается.
- Для сравнения тегов используется secrets.compare_digest.

## Модуль cryptocore.hash.sha256

Модуль реализует алгоритм хеширования SHA-256
в соответствии со стандартом FIPS 180-4.

Размер блока составляет 64 байта.
Размер результата составляет 256 бит (32 байта).

### rotate_right

```text
rotate_right(value: int, shift: int) -> int
```

**Назначение**

Выполняет циклический сдвиг 32-битного числа вправо.

**Параметры**

- value (int) — исходное 32-битное беззнаковое число.
- shift (int) — количество позиций сдвига от 0 до 32.

**Возвращаемое значение**

- int — результат циклического сдвига.

**Исключения**

- ValueError — значение сдвига выходит за допустимые границы.

**Пример**

```python
from cryptocore.hash.sha256 import rotate_right

result = rotate_right(1, 1)

assert result == 0x80000000
```

### Класс SHA256

```text
SHA256()
```

**Назначение**

Вычисляет хеш SHA-256 с возможностью обработки
данных по частям.

Конструктор не принимает аргументов.

**Методы**

```text
update(data: bytes) -> None
digest() -> str
copy() -> SHA256
process_block(block: bytes) -> None
padding() -> bytes
```

- update — принимает очередную часть сообщения.
- digest — возвращает хеш в виде строки из 64 HEX-символов.
- copy — создаёт независимую копию текущего состояния.
- process_block — обрабатывает один блок длиной 64 байта.
- padding — возвращает дополнение с длиной сообщения в битах.

**Параметры**

- data (bytes) — входные данные произвольной длины.
- block (bytes) — блок размером ровно 64 байта.

**Возвращаемое значение**

Метод digest возвращает шестнадцатеричную строку
в нижнем регистре и сохраняет состояние объекта.

**Ограничения и исключения**

- Входные данные должны передаваться в бинарном формате.
- Размер сообщения должен быть меньше 2^64 бит.
- OverflowError — длина сообщения в битах не помещается
  в 8 байт при формировании дополнения.
- Метод process_block самостоятельно не проверяет размер блока.

**Пример**

```python
from cryptocore.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"a")
hasher.update(b"bc")

result = hasher.digest()

assert result == (
    "ba7816bf8f01cfea414140de5dae2223"
    "b00361a396177a9cb410ff61f20015ad"
)
```

**Пример копирования состояния**

```python
from cryptocore.hash.sha256 import SHA256

hasher = SHA256()
hasher.update(b"Hello")

other = hasher.copy()
other.update(b" World")

assert hasher.digest() != other.digest()
```

**Безопасность**

SHA-256 позволяет контролировать целостность данных
при наличии доверенного значения хеша.
Для проверки подлинности сообщений используется HMAC.

## Модуль cryptocore.hash.sha3_256

Модуль реализует алгоритм SHA3-256 на основе конструкции
Keccak в соответствии со стандартом FIPS 202.

Размер обрабатываемого блока составляет 136 байт.
Размер результата составляет 256 бит (32 байта).

### rotate_left

```text
rotate_left(value: int, shift: int) -> int
```

**Назначение**

Выполняет циклический сдвиг 64-битного числа влево.

**Параметры**

- value (int) — исходное 64-битное беззнаковое число.
- shift (int) — количество позиций сдвига от 0 до 64.

**Возвращаемое значение**

- int — результат циклического сдвига.

**Исключения**

- ValueError — значение сдвига выходит за допустимые границы.

**Пример**

```python
from cryptocore.hash.sha3_256 import rotate_left

result = rotate_left(1, 1)

assert result == 2
```

### Класс SHA3_256

```text
SHA3_256()
```

**Назначение**

Вычисляет хеш SHA3-256 с последовательной обработкой
входных данных.

Конструктор не принимает аргументов.

**Методы**

```text
update(data: bytes) -> None
digest() -> str
process_block(block: bytes) -> None
permute() -> None
```

- update — принимает очередную часть сообщения.
- digest — возвращает хеш в виде строки из 64 HEX-символов.
- process_block — обрабатывает блок длиной 136 байт.
- permute — выполняет 24 раунда преобразования Keccak.

**Параметры**

- data (bytes) — входные данные произвольной длины.
- block (bytes) — блок размером ровно 136 байт.

**Возвращаемое значение**

Метод digest возвращает шестнадцатеричную строку
в нижнем регистре и сохраняет состояние объекта.

**Ограничения и исключения**

- Входные данные должны передаваться в бинарном формате.
- Метод process_block самостоятельно не проверяет размер блока.
- Для обычного хеширования используются методы update и digest.
- При корректных входных данных специальные исключения
  не предусмотрены.

**Пример**

```python
from cryptocore.hash.sha3_256 import SHA3_256

hasher = SHA3_256()
hasher.update(b"abc")

result = hasher.digest()

assert result == (
    "3a985da74fe225b2045c172d6bd390bd"
    "855f086e3e9d525b46bfe24511431532"
)
```

**Безопасность**

SHA3-256 используется для вычисления хеша данных.
Для подтверждения подлинности сообщения требуется
механизм аутентификации с секретным ключом.

## Модуль cryptocore.mac.hmac

Модуль реализует HMAC-SHA256 в соответствии с RFC 2104
на основе собственной реализации SHA-256.

### Класс HMAC

```text
HMAC(key: bytes)
```

**Назначение**

Вычисляет код аутентификации сообщения с использованием
секретного ключа.

**Параметры конструктора**

- key (bytes) — секретный ключ произвольной длины.

Ключи длиннее 64 байт предварительно хешируются.
Ключи короче 64 байт дополняются нулевыми байтами
до размера блока SHA-256.

**Методы**

```text
update(data: bytes) -> None
digest() -> str
copy() -> HMAC
```

- update — принимает очередную часть сообщения.
- digest — возвращает вычисленный HMAC-SHA256.
- copy — создаёт независимую копию текущего состояния.

**Параметры методов**

- data (bytes) — сообщение или его очередная часть.

**Возвращаемое значение**

Метод digest возвращает строку из 64 HEX-символов
в нижнем регистре, соответствующую 32 байтам HMAC.

Вызов digest сохраняет состояние объекта.

**Ограничения и исключения**

- Ключ и сообщение должны передаваться в бинарном формате.
- Поддерживается обработка пустых сообщений.
- При корректных входных данных специальные исключения
  не предусмотрены.

**Пример вычисления и проверки HMAC**

```python
from secrets import compare_digest

from cryptocore.csprng import generate_random_bytes
from cryptocore.mac.hmac import HMAC

key = generate_random_bytes(32)

mac = HMAC(key)
mac.update(b"Hello")
tag = mac.digest()

check = HMAC(key)
check.update(b"Hello")

assert compare_digest(tag, check.digest())
```

**Пример обнаружения изменения сообщения**

```python
from secrets import compare_digest

from cryptocore.csprng import generate_random_bytes
from cryptocore.mac.hmac import HMAC

key = generate_random_bytes(32)

mac = HMAC(key)
mac.update(b"Hello")

changed = mac.copy()
changed.update(b"!")

assert not compare_digest(mac.digest(), changed.digest())
```

**Безопасность**

- Секретный ключ должен генерироваться с помощью
  криптографически стойкого генератора случайных чисел.
- Для HMAC-SHA256 рекомендуется использовать случайный
  ключ длиной 32 байта.
- Ключ необходимо хранить в защищённом месте.
- Для сравнения кодов аутентификации используется
  secrets.compare_digest.
- HMAC обеспечивает целостность и подлинность данных,
  но не скрывает содержимое сообщения.

## Модуль cryptocore.kdf.pbkdf2

Модуль реализует получение криптографических ключей
из паролей с помощью PBKDF2-HMAC-SHA256 в соответствии
с RFC 2898.

### hmac_sha256

```text
hmac_sha256(key: bytes, message: bytes) -> bytes
```

**Назначение**

Вспомогательная функция для вычисления HMAC-SHA256
с использованием собственной реализации HMAC.

**Параметры**

- key (bytes) — секретный ключ произвольной длины.
- message (bytes) — входное сообщение.

**Возвращаемое значение**

- bytes — результат HMAC-SHA256 длиной 32 байта.

**Исключения**

При корректных входных данных специальные исключения
не предусмотрены.

**Пример**

```python
from cryptocore.kdf.pbkdf2 import hmac_sha256

key = bytes.fromhex("0b" * 20)
message = b"Hi There"

result = hmac_sha256(key, message)

assert len(result) == 32
```

### pbkdf2_hmac_sha256

```text
pbkdf2_hmac_sha256(
    password: bytes | bytearray,
    salt: bytes,
    iterations: int = 100000,
    dklen: int = 32
) -> bytes
```

**Назначение**

Получает криптографический ключ заданной длины
из пароля и соли с помощью многократного вычисления
HMAC-SHA256.

**Параметры**

- password (bytes или bytearray) — пароль произвольной длины.
- salt (bytes) — соль произвольной длины.
- iterations (int) — положительное число итераций,
  по умолчанию 100000.
- dklen (int) — длина получаемого ключа в байтах,
  по умолчанию 32.

**Возвращаемое значение**

- bytes — полученный ключ длиной ровно dklen байт.

**Ограничения**

- Минимальное число итераций — 1.
- Минимальная длина ключа — 1 байт.
- Максимальная длина ключа — (2^32 - 1) × 32 байта.
- Фактическая доступная длина зависит от объёма памяти.

**Исключения**

- TypeError — неправильный тип пароля или соли.
- ValueError — некорректное число итераций.
- ValueError — недопустимая длина ключа.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256

password = b"ExamplePassword123!"
salt = generate_random_bytes(16)

key = pbkdf2_hmac_sha256(
    password,
    salt,
    iterations=100000,
    dklen=32,
)

assert len(key) == 32
```

**Пример проверки с известным результатом**

```python
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256

result = pbkdf2_hmac_sha256(
    b"password",
    b"salt",
    iterations=2,
    dklen=32,
)

assert result.hex() == (
    "ae4d0c95af6b46d32d0adff928f06dd0"
    "2a303f8ef3c251dfd6e2d85a95474c43"
)
```

Малое число итераций в данном примере используется
исключительно для тестирования.

**Безопасность**

- Для каждого нового пароля следует генерировать
  случайную соль длиной не менее 16 байт.
- Соль необходимо сохранять для повторного получения ключа.
- Число итераций следует выбирать с учётом
  производительности системы и требований безопасности.
- Для получения одинакового ключа необходимо использовать
  одинаковые пароль, соль, число итераций и длину ключа.
- Временные изменяемые буферы ключевого материала
  очищаются после завершения вычислений.
- Python не гарантирует полную очистку всех копий
  секретных данных из памяти.

## Модуль cryptocore.kdf.hkdf

Модуль реализует иерархическое получение ключей
на основе HMAC-SHA256 по схеме, предусмотренной
техническим заданием.

Используемая схема отличается от стандартного
алгоритма HKDF из RFC 5869.

### derive_key

```text
derive_key(
    master_key: bytes,
    context: str,
    length: int = 32
) -> bytes
```

**Назначение**

Получает ключ заданной длины из мастер-ключа
и строкового идентификатора назначения ключа.

Позволяет получать отдельные ключи для шифрования,
аутентификации и других операций.

**Параметры**

- master_key (bytes) — исходный мастер-ключ.
- context (str) — идентификатор назначения ключа,
  преобразуемый в UTF-8.
- length (int) — требуемая длина ключа в байтах,
  по умолчанию 32.

**Принцип работы**

Каждый блок результата вычисляется по формуле.

```text
T_i = HMAC-SHA256(master_key, context || counter)
```

Счётчик начинается с 1 и представляется четырьмя
байтами в порядке big-endian.

Полученные блоки объединяются, после чего результат
обрезается до требуемой длины.

**Возвращаемое значение**

- bytes — производный ключ длиной ровно length байт.

**Ограничения**

- Минимальная длина ключа — 1 байт.
- Максимальная длина ключа — (2^32 - 1) × 32 байта.
- Фактическая доступная длина зависит от объёма памяти.

**Исключения**

- TypeError — мастер-ключ не является bytes.
- TypeError — контекст не является строкой.
- ValueError — недопустимая длина ключа.

**Пример**

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf.hkdf import derive_key

master_key = generate_random_bytes(32)

encryption_key = derive_key(
    master_key, "encryption", 16
)

authentication_key = derive_key(
    master_key, "authentication", 32
)

assert len(encryption_key) == 16
assert len(authentication_key) == 32

assert encryption_key == derive_key(
    master_key, "encryption", 16
)

assert encryption_key != authentication_key[:16]
```

**Безопасность**

- Мастер-ключ необходимо хранить в защищённом месте.
- Для разных назначений следует использовать
  уникальные строки контекста.
- Одинаковые входные параметры дают одинаковый результат.
- При одинаковом мастер-ключе и контексте короткий ключ
  совпадает с началом более длинного ключа.
- Для получения мастер-ключа из пароля используется PBKDF2.
- Временный изменяемый буфер производного ключа
  очищается после завершения вычислений.

## Модуль cryptocore.cli_parser

Модуль отвечает за разбор аргументов командной строки,
проверку входных параметров и выполнение операций CryptoCore.

Для обработки аргументов используется стандартный
модуль Python argparse.

### build_parser

```text
build_parser() -> argparse.ArgumentParser
```

**Назначение**

Создаёт парсер аргументов для шифрования
и расшифрования данных.

**Параметры**

Отсутствуют.

**Возвращаемое значение**

- argparse.ArgumentParser — настроенный парсер аргументов AES.

**Пример**

```python
from cryptocore.cli_parser import build_parser

parser = build_parser()
print(parser.format_help())
```

### build_digest_parser

```text
build_digest_parser() -> argparse.ArgumentParser
```

**Назначение**

Создаёт парсер подкоманды dgst для вычисления хешей,
генерации и проверки HMAC.

**Параметры**

Отсутствуют.

**Возвращаемое значение**

- argparse.ArgumentParser — настроенный парсер команды dgst.

**Пример**

```python
from cryptocore.cli_parser import build_digest_parser

parser = build_digest_parser()
print(parser.format_help())
```

### build_derive_parser

```text
build_derive_parser() -> argparse.ArgumentParser
```

**Назначение**

Создаёт парсер подкоманды derive для получения
ключей из паролей с помощью PBKDF2-HMAC-SHA256.

**Параметры**

Отсутствуют.

**Возвращаемое значение**

- argparse.ArgumentParser — настроенный парсер команды derive.

**Пример**

```python
from cryptocore.cli_parser import build_derive_parser

parser = build_derive_parser()
print(parser.format_help())
```

Функции создания парсеров при обычном использовании
не предусматривают специальных исключений.

### parse_key

```text
parse_key(hex_key: str) -> bytes
```

**Назначение**

Проверяет шестнадцатеричное представление ключа AES-128
и преобразует его в байты.

**Параметры**

- hex_key (str) — строка длиной 32 HEX-символа.

**Возвращаемое значение**

- bytes — ключ длиной 16 байт.

**Исключения**

- ValueError — неправильная длина ключа или недопустимые символы.

**Пример**

```python
from cryptocore.cli_parser import parse_key

key = parse_key("00112233445566778899aabbccddeeff")

assert len(key) == 16
```

### parse_iv

```text
parse_iv(hex_iv: str) -> bytes
```

**Назначение**

Проверяет и преобразует шестнадцатеричное представление
вектора инициализации в байты.

**Параметры**

- hex_iv (str) — строка длиной 32 HEX-символа.

**Возвращаемое значение**

- bytes — вектор инициализации длиной 16 байт.

**Исключения**

- ValueError — неправильная длина IV или недопустимые символы.

**Пример**

```python
from cryptocore.cli_parser import parse_iv

iv = parse_iv("ffeeddccbbaa99887766554433221100")

assert len(iv) == 16
```

### parse_hex_data

```text
parse_hex_data(value: str, name: str) -> bytes
```

**Назначение**

Проверяет шестнадцатеричную строку произвольной длины
и преобразует её в бинарные данные.

Используется для обработки AAD, nonce и соли.

**Параметры**

- value (str) — строка с чётным количеством HEX-символов.
- name (str) — название параметра для сообщения об ошибке.

**Возвращаемое значение**

- bytes — преобразованные бинарные данные.

**Исключения**

- ValueError — нечётное количество символов
  или недопустимые символы.

**Пример**

```python
from cryptocore.cli_parser import parse_hex_data

aad = parse_hex_data("aabb", "AAD")

assert aad == b"\xaa\xbb"
```

### digest_main

```text
digest_main(argv: list[str]) -> int
```

**Назначение**

Выполняет вычисление SHA-256, SHA3-256,
генерацию или проверку HMAC-SHA256.

Поддерживает чтение файлов и стандартного ввода.
Данные обрабатываются частями по 8192 байта.

**Параметры**

- argv (list[str]) — список аргументов без имени
  подкоманды dgst.

**Возвращаемое значение**

- 0 — операция выполнена успешно.
- 1 — ошибка обработки данных или неудачная проверка HMAC.

**Исключения**

- SystemExit — завершение работы парсера при ошибке
  аргументов или запросе справки.

**Пример**

```python
from cryptocore.cli_parser import digest_main

result = digest_main([
    "--algorithm", "sha256",
    "--input", "README.md",
])

assert result == 0
```

### derive_main

```text
derive_main(argv: list[str]) -> int
```

**Назначение**

Получает криптографический ключ из пароля с помощью
PBKDF2-HMAC-SHA256.

При отсутствии соли автоматически генерируется
случайная соль длиной 16 байт.

**Параметры**

- argv (list[str]) — список аргументов без имени
  подкоманды derive.

**Возвращаемое значение**

- 0 — ключ успешно получен.
- 1 — ошибка генерации соли или записи результата.
- 2 — неправильные значения параметров.

**Формат вывода**

При отсутствии --output результат выводится
в стандартный поток вывода в формате:

```text
KEY_HEX SALT_HEX
```

При использовании --output ключ записывается в файл
в бинарном формате.
Соль выводится отдельно в стандартный поток ошибок.

**Исключения**

- SystemExit — завершение работы парсера при ошибке
  аргументов или запросе справки.

**Пример**

```python
from cryptocore.cli_parser import derive_main

result = derive_main([
    "--password", "password",
    "--salt", "73616c74",
    "--iterations", "2",
    "--length", "32",
])

assert result == 0
```

В примере используются тестовый пароль
и уменьшенное число итераций.

### main

```text
main(argv: list[str] | None = None) -> int
```

**Назначение**

Основная функция интерфейса командной строки.
Определяет запрошенную операцию и передаёт управление
соответствующему обработчику.

Поддерживаемые операции:

- Шифрование и расшифрование AES.
- Хеширование SHA-256 и SHA3-256.
- Генерация и проверка HMAC-SHA256.
- Получение ключей PBKDF2-HMAC-SHA256.

**Параметры**

- argv (list[str] или None) — аргументы командной строки.
  При отсутствии используются sys.argv[1:].

**Возвращаемое значение**

- 0 — успешное выполнение.
- 1 — ошибка выполнения операции.
- 2 — ошибка входных параметров.

**Исключения**

- SystemExit — завершение работы argparse при
  некорректных аргументах с кодом 2
  или запросе справки с кодом 0.

**Пример**

```python
from cryptocore.cli_parser import main

result = main([
    "dgst",
    "--algorithm", "sha256",
    "--input", "README.md",
])

assert result == 0
```

### Безопасность командной строки

- Перед выполнением операций проверяются входные параметры.
- При расшифровании GCM данные записываются только
  после успешной проверки подлинности.
- При получении ключа временный изменяемый буфер
  пароля перезаписывается нулями.
- Пароли и ключи, переданные через аргументы командной
  строки, могут сохраняться в истории команд
  и быть доступны через список процессов.
- Значения ключей и паролей из примеров предназначены
  исключительно для тестирования.

## Модуль cryptocore.__main__

Модуль является точкой входа при запуске CryptoCore
через интерпретатор Python.

Вызывает функцию main из модуля cryptocore.cli_parser
и передаёт её результат в sys.exit.

**Пример запуска**

```powershell
python -m cryptocore --help
```

**Коды завершения**

- 0 — успешное выполнение.
- 1 — ошибка операции.
- 2 — ошибка аргументов командной строки.

## Диаграмма зависимостей между модулями

Диаграмма показывает основные зависимости между
модулями CryptoCore и внешней библиотекой PyCryptodome.

Стрелка направлена от модуля к его зависимости.

```mermaid
flowchart TD
    MAIN["__main__"] --> CLI["cli_parser"]

    CLI --> IO["file_io"]
    CLI --> RNG["csprng"]

    CLI --> ECB["modes.ecb"]
    CLI --> CBC["modes.cbc"]
    CLI --> CFB["modes.cfb"]
    CLI --> OFB["modes.ofb"]
    CLI --> CTR["modes.ctr"]
    CLI --> GCM["modes.gcm"]

    CLI --> SHA256["hash.sha256"]
    CLI --> SHA3["hash.sha3_256"]
    CLI --> HMAC["mac.hmac"]
    CLI --> PBKDF2["kdf.pbkdf2"]

    CBC --> ECB
    CFB --> ECB
    OFB --> ECB
    CTR --> ECB

    ECB --> AES["Crypto.Cipher.AES"]
    CBC --> AES
    CFB --> AES
    OFB --> AES
    CTR --> AES
    GCM --> AES

    GCM --> RNG

    HMAC --> SHA256
    PBKDF2 --> HMAC
    HKDF["kdf.hkdf"] --> PBKDF2

    ETM["aead.etm"] --> CTR
    ETM --> HMAC
    ETM --> RNG
    ETM --> GCM
```

### Описание зависимостей

- __main__ — точка входа приложения.
- cli_parser — обработка команд и вызов основных операций.
- file_io — чтение и запись бинарных файлов.
- csprng — генерация криптографически стойких случайных байтов.
- modes — реализация режимов шифрования AES.
- Crypto.Cipher.AES — внешний примитив AES из PyCryptodome.
- hash — собственные реализации SHA-256 и SHA3-256.
- mac.hmac — вычисление HMAC на основе SHA-256.
- kdf.pbkdf2 — получение ключей с использованием HMAC.
- kdf.hkdf — получение производных ключей с помощью
  вспомогательной функции hmac_sha256 из kdf.pbkdf2.
- aead.etm — объединение AES-CTR и HMAC-SHA256.

Модули CBC, CFB, OFB и CTR используют константу размера
блока из модуля ECB. CBC также использует функции
добавления и удаления дополнения PKCS#7.

Модуль Encrypt-then-MAC импортирует исключение
AuthenticationError из модуля GCM.

Стандартные модули Python для упрощения диаграммы
не отображены.
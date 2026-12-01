#!/usr/bin/env python3
"""
Модель угроз бизнес-процесса «Оформление и оплата заказа в интернет-магазине».
Практическое задание №5 по дисциплине «Обеспечение информационной безопасности
бизнес-процессов». Подход Threat Modeling as Code, библиотека OWASP pytm.

Запуск:
    python order_process_model.py --dfd | dot -Tpng -o dfd.png
    python order_process_model.py --report templates/report_template.md > report.md
    python order_process_model.py --json threats.json

Значения controls описывают текущее (незащищённое) состояние системы,
поэтому pytm находит угрозы, которые возникают при отсутствии мер защиты.
"""
from pytm import (TM, Actor, Boundary, Classification, Data, Dataflow, Datastore,
                  DatastoreType, Server)

tm = TM("Модель угроз: оформление и оплата заказа в интернет-магазине")
tm.description = (
    "Упрощённая архитектура процесса онлайн-покупки: клиент выбирает товары, "
    "оформляет заказ и оплачивает его через внешний платёжный шлюз. "
    "Сервис заказов хранит персональные данные и историю покупок в базе данных, "
    "сессии пользователей хранятся в Redis."
)
tm.isOrdered = True          # потоки нумеруются в порядке выполнения процесса
tm.mergeResponses = True     # запрос и ответ рисуются одной двунаправленной стрелкой
tm.assumptions = [
    "Номера банковских карт вводятся на странице платёжного шлюза и в магазин не попадают",
    "Сервисы внутренней сети доступны только из DMZ",
]

# ---------------------------------------------------------------- границы доверия
internet = Boundary("Интернет (недоверенная зона)")
dmz = Boundary("DMZ")
internal_net = Boundary("Внутренняя сеть")
external_payment = Boundary("Внешний платёжный провайдер")

# ---------------------------------------------------------------- компоненты
customer = Actor("Клиент (браузер)")
customer.inBoundary = internet

web_app = Server("Веб-приложение (Frontend)")
web_app.inBoundary = dmz
web_app.OS = "Linux"
web_app.controls.isHardened = False
web_app.controls.sanitizesInput = False
web_app.controls.encodesOutput = True
web_app.controls.hasAccessControl = True
web_app.controls.implementsCSRFToken = False

api_gateway = Server("API-шлюз")
api_gateway.inBoundary = internal_net
api_gateway.OS = "Linux"
api_gateway.controls.authenticatesSource = False
api_gateway.controls.validatesInput = False
api_gateway.controls.implementsAuthenticationScheme = True
api_gateway.controls.hasAccessControl = True

order_service = Server("Сервис заказов")
order_service.inBoundary = internal_net
order_service.OS = "Linux"
order_service.controls.isHardened = False
order_service.controls.validatesInput = True
order_service.controls.hasAccessControl = True
order_service.controls.providesIntegrity = False

payment_gateway = Server("Платёжный шлюз (внешний)")
payment_gateway.inBoundary = external_payment
# Шлюз принадлежит стороннему провайдеру (защищается им по PCI DSS), поэтому сам
# компонент вне области моделирования; потоки к нему и от него анализируются.
payment_gateway.inScope = False
payment_gateway.controls.isHardened = True
payment_gateway.controls.providesIntegrity = True

order_db = Datastore("БД заказов (персональные данные)")
order_db.inBoundary = internal_net
order_db.type = DatastoreType.SQL
order_db.isSQL = True
order_db.storesPII = True
order_db.storesSensitiveData = True
order_db.controls.isEncryptedAtRest = False
order_db.controls.isHardened = False
order_db.controls.hasAccessControl = True
order_db.maxClassification = Classification.RESTRICTED

session_store = Datastore("Хранилище сессий (Redis)")
session_store.inBoundary = internal_net
session_store.storesSensitiveData = True
session_store.controls.isEncryptedAtRest = False
session_store.controls.hasAccessControl = False
session_store.maxClassification = Classification.SECRET

# ---------------------------------------------------------------- данные
order_data = Data("Состав заказа, ФИО, телефон, адрес доставки",
                  classification=Classification.RESTRICTED, isPII=True)
session_token = Data("Идентификатор сессии", classification=Classification.SECRET,
                     isCredentials=True)
payment_request = Data("Номер заказа и сумма платежа", classification=Classification.SENSITIVE)
payment_status = Data("Статус оплаты", classification=Classification.SENSITIVE)

# ---------------------------------------------------------------- потоки данных
def flow(src, dst, name, protocol, port, encrypted, data, response_to=None, session=False):
    """Создаёт поток данных и задаёт его свойства одной строкой."""
    f = Dataflow(src, dst, name)
    f.protocol = protocol
    if port:
        f.dstPort = port
    f.controls.isEncrypted = encrypted
    f.data = data
    f.usesSessionTokens = session
    if response_to is not None:
        f.responseTo = response_to
    return f


f1 = flow(customer, web_app, "HTTP-запрос (каталог, корзина, оформление)", "HTTPS", 443, True,
          order_data, session=True)
flow(web_app, customer, "Страница и cookie сессии", "HTTPS", None, True, session_token,
     response_to=f1, session=True)
flow(web_app, session_store, "Проверка сессии", "Redis", 6379, False, session_token, session=True)
flow(web_app, api_gateway, "Вызов бизнес-логики", "REST/HTTPS", 443, True, order_data)
f4 = flow(api_gateway, order_service, "Создание заказа", "gRPC", 50051, False, order_data)
flow(order_service, order_db, "Запись и чтение заказа", "SQL", 5432, False, order_data)
flow(order_service, payment_gateway, "Инициирование платежа", "HTTPS", 443, True, payment_request)
flow(payment_gateway, order_service, "Уведомление об оплате (callback)", "HTTPS", 443, True,
     payment_status)
flow(order_service, api_gateway, "Статус заказа", "gRPC", None, False, payment_status,
     response_to=f4)

if __name__ == "__main__":
    tm.process()

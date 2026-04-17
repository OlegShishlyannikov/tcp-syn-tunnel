CC     = gcc
CFLAGS = -Wall -O2
PREFIX = /usr/local

all: syntunserver syntunclient

syntunserver: syntunserver.c tun_common.h
	$(CC) $(CFLAGS) -o syntunserver syntunserver.c -lpthread

syntunclient: syntunclient.c tun_common.h
	$(CC) $(CFLAGS) -o syntunclient syntunclient.c -lpthread

clean:
	rm -f syntunserver syntunclient

install-server: syntunserver
	install -m 755 syntunserver $(PREFIX)/bin/syntunserver
	install -d /etc/syntun
	test -f /etc/syntun/server.conf || install -m 644 server.conf.example /etc/syntun/server.conf
	install -m 644 syntun-server@.service /etc/systemd/system/
	systemctl daemon-reload
	@echo ""
	@echo "Готово. Отредактируйте /etc/syntun/server.conf, затем:"
	@echo "  systemctl enable --now syntun-server@7777"

install-client: syntunclient
	install -m 755 syntunclient $(PREFIX)/bin/syntunclient
	install -d /etc/syntun
	test -f /etc/syntun/client.conf || install -m 644 client.conf.example /etc/syntun/client.conf
	install -m 644 syntun-client.service /etc/systemd/system/
	systemctl daemon-reload
	@echo ""
	@echo "Готово. Отредактируйте /etc/syntun/client.conf, затем:"
	@echo "  systemctl enable --now syntun-client"

uninstall-server:
	systemctl disable --now syntun-server@* 2>/dev/null || true
	rm -f $(PREFIX)/bin/syntunserver
	rm -f /etc/systemd/system/syntun-server@.service
	systemctl daemon-reload

uninstall-client:
	systemctl disable --now syntun-client 2>/dev/null || true
	rm -f $(PREFIX)/bin/syntunclient
	rm -f /etc/systemd/system/syntun-client.service
	systemctl daemon-reload

list:
	@echo "all              - собрать и сервер и клиента"
	@echo "syntunserver     - собрать только сервер"
	@echo "syntunclient     - собрать только клиент"
	@echo "clean            - удалить все артефакты"
	@echo "install-server   - установить сервер (systemd + конфиг)"
	@echo "install-client   - установить клиент (systemd + конфиг)"
	@echo "uninstall-server - удалить артефакты сервера"
	@echo "uninstall-client - удалить артефакты клиента"
	@echo "list             - вывести этот список"

.PHONY: all clean install-server install-client uninstall-server uninstall-client list

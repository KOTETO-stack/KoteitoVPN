#!/usr/bin/env python3
# parity_filter_clean_gen.py — генератор фикстуры raw_configs.json для
# parity-теста filter_clean (запускается без аргументов, пишет JSON-список строк).
import json
import sys

rows = []

def add(s):
    rows.append(s)

# --- валидные основные протоколы ---
add("vless://uid@1.2.3.4:443?type=ws&host=cdn.example.com&fp=chrome&sni=cdn.example.com#Германия • Франкфурт")
add("trojan://pass@h2.example.com:8443?sni=h2.example.com&security=tls#Trojan node 2")
add("hy2://pass@3.4.5.6:8443?sni=h3.example.com&obfs=salamander&obfs-password=pp#hy2 three")
add("hysteria2://pass@h4.example.com:8443?sni=h4.example.com#полное имя протокола")
add("vless://uid@h5.example.com:443?security=reality&pbk=PUBKEY&fp=chrome&sni=www.example.com#Reality пример")
add("vless://uid@h6.example.com:443?security=reality&security=tls&sni=a.example.com#дубль security: dict берёт ПОСЛЕДНЕЕ → tls")
add("vless://uid@h7.example.com:443?security=REALITY&sni=b.example.com#security в верхнем регистре → reality tag «reality»")

# --- несколько «@»: адрес после ПОСЛЕДНЕГО ---
add("vless://user@pass@8.8.8.8:443?sni=c.example.com#двойная собака")
add("vless://u@p@w@9.9.9.9:443#тройная собака")

# --- «@» в параметрах не мешает ---
add("vless://uid@7.7.7.7:443?host=гость@пример#at внутри query")

# --- IPv6 ---
add("vless://uid@[2001:db8::1]:443?sni=v6.example.com#IPv6 в скобках")
add("vless://uid@2001:db8::2:443#битый IPv6 без скобок → отбраковка")

# --- путь после порта ---
add("vless://uid@h9.example.com:443/path/here?sni=p.example.com#путь в URI")

# --- мусорные протоколы ---
add("vmess://eyJhZGQiOiJoMTAuZXhhbXBsZS5jb20iLCJwb3J0Ijo0NDN9#vmess не поддерживается")
add("ss://YWVzLTI1Ni1nY206cHc=@11.11.11.11:8388#ss не поддерживается")
add("socks5://12.12.12.12:1080#socks мусор")

# --- substring-мусор ---
add("vless://uid@h13.example.com:443#истёк срок — кириллица")
add("vless://uid@h14.example.com:443#expired badge")
add("vless://uid@h15.example.com:443#INVALID config")
add("vless://uid@h16.example.com:443#не работает давно")

# --- слова-стопы: только целиком ---
add("vless://uid@h17.example.com:443#bns test node")
add("vless://uid@h18.example.com:443#demo server")
add("vless://uid@h19.example.com:443#fake node")
add("vless://uid@h20.example.com:443#sample config")
add("vless://uid@h21.example.com:443#samples нет совпадения (слово длиннее)")
add("vless://uid@h22.example.com:443#Toronto — «tor» внутри слова НЕ режем (но это ai-слово)")
add("vless://uid@h23.example.com:443#fastest — «bns» нет, ok")
add("vless://uid@h24.example.com:443#Doctor Who — тоже ок")

# --- github-хосты ---
add("vless://uid@github.com:443#github хост")
add("vless://uid@raw.githubusercontent.com:443#githubusercontent")
add("vless://uid@my.github.com:443#поддомен github → тоже мусор")
add("vless://uid@notgithub.com:443#похоже, но не github → валид")

# --- ai_only: insecure ---
add("vless://uid@h30.example.com:443?allowInsecure=1&sni=d.example.com#insecure единица")
add("vless://uid@h31.example.com:443?allowInsecure=true&sni=e.example.com#insecure true")
add("vless://uid@h32.example.com:443?insecure=TRUE&sni=f.example.com#insecure TRUE")
add("vless://uid@h33.example.com:443?allowInsecure=0&sni=g.example.com#insecure ноль → обычный")
add("vless://uid@h34.example.com:443?insecure=false&sni=h.example.com#insecure false → обычный")

# --- ai_only: протоколы ---
add("wireguard://h35.example.com:51820?publickey=PK#wireguard")
add("warp://h36.example.com:2408#warp")

# --- ai_only: подстроки/слова/IP ---
add("vless://uid@h37.example.com:443#WARP cloudflare узел")
add("vless://uid@h38.example.com:443#Cloudflare-Warp строчная проверка")
add("vless://uid@1.1.1.1:443#чистый 1.1.1.1")
add("vless://uid@h40.example.com:443#tor onion выход")
add("vless://uid@h41.example.com:443#Onion piña — onion в подстроке")
add("vless://uid@h42.example.com:443#x1.1.1.1x — IP внутри текста НЕ триггер")
add("vless://uid@h43.example.com:443#порт 1.1.1.12? нет — после IP цифра → не ai")

# --- дедуп по host:port ---
add("vless://uid@dup.example.com:443#дубликат 1")
add("vless://uid@dup.example.com:443?security=reality#дубликат 2 (другое имя — всё равно дедуп)")
add("trojan://pw@dup.example.com:443#дубликат 3 (другой протокол, тот же host:port)")
add("vless://uid@dup.example.com:8443#другой порт — остаётся")

# --- пустой порт / нет порта / мусорный хостпорт ---
add("vless://uid@h50.example.com:44x#порт не цифры → отбраковка")
add("vless://uid@h51.example.com#нет порта → отбраковка")
add("vless://#пусто → отбраковка")
add("просто текст без схемы → отбраковка")
add("vless://uid@h52.example.com:99999999999#гигантский порт")
add("vless://uid@:443#пустой хост")

json.dump(rows, sys.stdout, ensure_ascii=False)

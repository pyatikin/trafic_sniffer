# Сбока

gradle clean shadowJar

# Вывод интерфейсов

![img_1.png](img_1.png)

# Тест входящего трафика

sudo java -jar build/libs/trafic_sniffer-1.0-SNAPSHOT-all.jar eth0 incoming:37008

отправка тестового запроса

echo "start" | nc -u localhost 3700

результат
![img.png](img.png)

# Тест исходящего трафика

sudo java -jar build/libs/trafic_sniffer-1.0-SNAPSHOT-all.jar eth0 outgoing:172.18.83.124:
37008

nc -u -l 37008

echo "hello" | nc -u 192.168.1.100 9999

![img_2.png](img_2.png)
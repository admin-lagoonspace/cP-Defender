# The test image plus pdo_mysql, so the administrator watch can be run
# against a real MariaDB/MySQL and real WordPress (SERV-89 AC1-AC9).
ARG PHP_STREAM=7.4
FROM serverscrub-test:php${PHP_STREAM}
RUN dnf -y -q install php-mysqlnd && dnf clean all && php -m | grep -qi pdo_mysql

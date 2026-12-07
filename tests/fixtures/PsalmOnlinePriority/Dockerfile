FROM php:8.3-apache
RUN apt-get update \
    && apt-get install -y --no-install-recommends libsqlite3-dev \
    && docker-php-ext-install sqlite3 \
    && rm -rf /var/lib/apt/lists/*
COPY . /var/www/html
RUN sed -ri 's!Listen 80!Listen 8080!g; s!<VirtualHost \*:80>!<VirtualHost *:8080>!g' \
    /etc/apache2/ports.conf /etc/apache2/sites-available/000-default.conf
EXPOSE 8080

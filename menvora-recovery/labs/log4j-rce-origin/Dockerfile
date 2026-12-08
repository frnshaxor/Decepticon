FROM eclipse-temurin:17-jdk
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN curl -sSLO https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-api/2.14.1/log4j-api-2.14.1.jar \
 && curl -sSLO https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar
COPY commons-collections-3.2.1.jar ./
COPY App.java log4j2.xml ./
RUN javac -cp 'log4j-api-2.14.1.jar:log4j-core-2.14.1.jar' App.java
CMD ["java","-Dcom.sun.jndi.ldap.object.trustSerialData=true","-cp",".:log4j-api-2.14.1.jar:log4j-core-2.14.1.jar:commons-collections-3.2.1.jar","App"]

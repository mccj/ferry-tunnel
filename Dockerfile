FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG APP=Tunnel.Remote
WORKDIR /src
COPY global.json ./
COPY src/ ./src/
RUN dotnet publish src/${APP}/${APP}.csproj -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:11.0
ARG APP=Tunnel.Remote
WORKDIR /app
COPY --from=build /out ./
ENV APP_NAME=${APP}
RUN mkdir -p /data
ENTRYPOINT ["sh", "-c", "exec dotnet /app/$APP_NAME.dll"]

from pyramid.config import Configurator


def main(global_config, **settings):
    config = Configurator(settings=settings)
    config.add_route("home", "/")
    config.add_route("admin", "/admin")
    config.add_route("login", "/login")
    config.add_route("api_item", "/api/items/{id}")
    config.add_route("legacy", "/legacy")
    config.add_view("pyramid_app.views.legacy", route_name="legacy")
    config.scan()
    return config.make_wsgi_app()

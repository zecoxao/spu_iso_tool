#include <QApplication>
#include "mainwindow.h"

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName("spu_iso_tool");
    QApplication::setOrganizationName("zecoxao");
#ifdef SPU_ISO_TOOL_VERSION
    QApplication::setApplicationVersion(SPU_ISO_TOOL_VERSION);
#endif

    MainWindow w;
    w.show();
    return app.exec();
}

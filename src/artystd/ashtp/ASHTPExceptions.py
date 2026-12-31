#lwkey kinda sad i need this many errors wtf
class ASHTPException(Exception):
    pass
class HandshakeError(ASHTPException):
    pass
class ParsingError(ASHTPException):
    pass
class ReplayError(ASHTPException):
    pass
class ContentTooLarge(ASHTPException):
    pass
class ErrorHandlingError(ASHTPException): #tf
    pass
class ClientTooOldError(ASHTPException):
    pass
class KeyLacksPermissionError(ASHTPException):
    pass
class ASHTPGeneralException(ASHTPException):
    pass
class MalformedHeader(ASHTPException):
    pass
class TamperedPackage(ASHTPException):
    pass
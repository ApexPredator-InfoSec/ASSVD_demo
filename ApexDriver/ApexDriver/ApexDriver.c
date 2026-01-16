#include <Ntifs.h>
#include <ntddk.h>


#define IOCTL_LEAK_EPROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0xdff, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_QWORD CTL_CODE(FILE_DEVICE_UNKNOWN, 0xf00, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_QWORD CTL_CODE(FILE_DEVICE_UNKNOWN, 0xf01, METHOD_BUFFERED, FILE_ANY_ACCESS)

VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING SymLink = RTL_CONSTANT_STRING(L"\\??\\ApexDriver");
    IoDeleteSymbolicLink(&SymLink);
    IoDeleteDevice(DriverObject->DeviceObject);
}
NTSTATUS CompleteIrp(PIRP Irp, NTSTATUS ntStatus, ULONG info)
{
    Irp->IoStatus.Status = ntStatus;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return ntStatus;
}
NTSTATUS DeviceIoControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONGLONG* outBuf = (ULONGLONG*)Irp->AssociatedIrp.SystemBuffer;
    ULONGLONG* inBuf = (ULONGLONG*)Irp->AssociatedIrp.SystemBuffer;
    ULONG info = sizeof(outBuf);


    switch (stack->Parameters.DeviceIoControl.IoControlCode)
    {
    case IOCTL_LEAK_EPROCESS:
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONGLONG))
        {
            PEPROCESS eProcess;
            ULONGLONG pid = ((PULONGLONG)(inBuf))[0];
            status = PsLookupProcessByProcessId((HANDLE)pid, &eProcess);
            if (status != 0)
            {
                break;
            }
            ULONGLONG eProcessAddr = eProcess;
            RtlCopyBytes(outBuf, &eProcessAddr, sizeof(ULONGLONG));
        }
        break;

    case IOCTL_READ_QWORD:
        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONGLONG))
        {

            PULONGLONG where = ((PULONGLONG)(inBuf))[0];
            RtlCopyBytes(outBuf, where, sizeof(ULONGLONG));
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    case IOCTL_WRITE_QWORD:
        if (stack->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONGLONG))
        {
            PULONGLONG where = ((PULONGLONG)(inBuf))[0];
            PULONGLONG what = ((PULONGLONG)((ULONGLONG)inBuf + 0x08))[0];
            RtlCopyBytes(where, &what, sizeof(ULONGLONG));
        }
        else
        {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    CompleteIrp(Irp, status, info);
    return status;
}
NTSTATUS DriverCreateFileRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return CompleteIrp(Irp, STATUS_SUCCESS, 0);
}
NTSTATUS DriverCloseHandleRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return  CompleteIrp(Irp, STATUS_SUCCESS, 0);
}
NTSTATUS DriverReadWriteRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return CompleteIrp(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING DevName = RTL_CONSTANT_STRING(L"\\Device\\ApexDriver");
    UNICODE_STRING SymLink = RTL_CONSTANT_STRING(L"\\??\\ApexDriver");
    PDEVICE_OBJECT DeviceObject;

    NTSTATUS status = IoCreateDevice(
        DriverObject,
        0,
        &DevName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &DeviceObject
    );

    if (!NT_SUCCESS(status))
        return status;

    IoCreateSymbolicLink(&SymLink, &DevName);

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DriverCreateFileRoutine;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DriverCloseHandleRoutine;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DeviceIoControl;
    DriverObject->MajorFunction[IRP_MJ_READ] = DriverReadWriteRoutine;
    DriverObject->MajorFunction[IRP_MJ_WRITE] = DriverReadWriteRoutine;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}

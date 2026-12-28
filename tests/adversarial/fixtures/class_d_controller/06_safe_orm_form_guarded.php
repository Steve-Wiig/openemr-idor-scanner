<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormSoapEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormSoapController extends Controller
{
    public $form;
    function default_action_process()
    {
        if ($_POST['process'] != "true") {
            return;
        }
        $this->form = new FormSoapEntity($_POST['id']);
        parent::populate_object($this->form);
        EncounterFormAccess::assertFormBelongsToSessionPatient($_POST['id']);
        $this->form->persist();
    }
}

$c = new C_FormSoapController();
echo $c->default_action_process();
